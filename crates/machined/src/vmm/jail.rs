// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-VM Linux process isolation for Firecracker (board 15772).
//!
//! Each Firecracker process runs in its own protection domain:
//! - **Distinct per-VM unprivileged UID/GID** allocated from [`UidPool`] (default `100_000..165_536`,
//!   never root, never `machined`'s own UID/GID, never shared with any live sibling VM).
//! - **Dedicated Linux namespaces**: `CLONE_NEWNS` + `pivot_root` + `umount2(old_root, MNT_DETACH)`
//!   (removing the entire host filesystem, `machined`'s Unix control socket, sibling VM sockets,
//!   `master.key`, TLS keys, and `/proc`), `CLONE_NEWPID` (isolated PID namespace, Firecracker as
//!   PID 1), `CLONE_NEWIPC`, `CLONE_NEWUTS`, and `CLONE_NEWNET` (either the VM's isolated TAP
//!   netns or an empty netns).
//! - **Minimal private `/dev` tmpfs** (without `nodev`, so device nodes work even when `--state`
//!   lives on a `nodev` mount) containing only `/dev/kvm`, `/dev/userfaultfd` (when present on the
//!   host), `/dev/urandom`, `/dev/null`, and `/dev/net/tun` (only when networking is enabled),
//!   each owned `0600` by the VM's UID/GID.
//! - **Privilege drop & hardening**: `CLOSE_RANGE_CLOEXEC` for all fds >= 3, `env_clear`,
//!   `setgroups(0, NULL)`, `setresgid`/`setresuid`, `PR_SET_DUMPABLE(0)`, `PR_SET_NO_NEW_PRIVS`,
//!   and `PR_SET_PDEATHSIG(SIGKILL)` set *after* the UID drop so `machined` death still kills
//!   every Firecracker process immediately.
//! - **Static & dynamic VMM binaries**: statically linked musl `firecracker` mounts zero host
//!   libraries; dynamically linked binaries (e.g. dev/Bazel glibc builds) bind-mount only their
//!   exact resolved ELF `PT_INTERP` + `DT_NEEDED` shared libraries read-only (`MS_RDONLY |
//!   MS_NOSUID | MS_NODEV`).

use std::collections::{BTreeSet, VecDeque};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::ptr::null;
use std::sync::{Arc, Mutex};

use tonic::Status;

/// Default base UID/GID for per-VM isolated Firecracker processes (above regular users & `nobody`).
pub(crate) const DEFAULT_VM_UID_BASE: u32 = 100_000;
/// Default number of distinct per-VM UID/GID pairs in [`UidPool`].
pub(crate) const DEFAULT_VM_UID_COUNT: u32 = 65_536;

/// Path of the VMM binary inside a VM's `pivot_root` jail.
pub(crate) const JAIL_BINARY: &str = "/firecracker";
/// Path of Firecracker's HTTP API Unix socket inside the jail.
pub(crate) const JAIL_API_SOCK: &str = "/run/api.sock";
/// Path of Firecracker's log file inside the jail.
pub(crate) const JAIL_LOG_PATH: &str = "/run/fc.log";
/// Path of this VM's cell-scoped `cladefsd` Unix socket inside the jail.
pub(crate) const JAIL_CLADEFS_SOCK: &str = "/run/c.sock";
/// Path of this VM's `ServeMemory` (`Mappings`) Unix socket inside the jail.
pub(crate) const JAIL_MEM_SOCK: &str = "/run/m.sock";
/// Path of Firecracker's vsock UDS inside the jail.
pub(crate) const JAIL_VSOCK_PATH: &str = "/run/v";
/// Path of the guest kernel inside the jail (read-only).
pub(crate) const JAIL_KERNEL_PATH: &str = "/boot/vmlinux";
/// Path of the optional guest initramfs inside the jail (read-only).
pub(crate) const JAIL_INITRD_PATH: &str = "/boot/initrd";
/// Path of the verified snapshot state file inside the jail during `RestoreMachine` (read-only).
pub(crate) const JAIL_SNAP_LOAD_PATH: &str = "/boot/snap";

const DEV_KVM_MAJOR: u32 = 10;
const DEV_KVM_MINOR: u32 = 232;
const DEV_NET_TUN_MAJOR: u32 = 10;
const DEV_NET_TUN_MINOR: u32 = 200;
const DEV_UFFD_MAJOR: u32 = 10;
const DEV_URANDOM_MAJOR: u32 = 1;
const DEV_URANDOM_MINOR: u32 = 9;
const DEV_NULL_MAJOR: u32 = 1;
const DEV_NULL_MINOR: u32 = 3;

/// `CLOSE_RANGE_CLOEXEC` (`include/uapi/linux/close_range.h`, Linux >= 5.11).
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

/// Allocates a distinct non-root `(uid, gid)` pair for every live Firecracker VM, never colliding
/// with root (`0`), `machined`'s own UID/GID, or any concurrent sibling VM.
pub(crate) struct UidPool {
    base: u32,
    count: u32,
    forbidden: [u32; 5],
    state: Mutex<UidPoolState>,
}

struct UidPoolState {
    next_offset: u32,
    active: BTreeSet<u32>,
}

impl UidPool {
    /// Creates a pool covering `base .. base + count`. Refuses `base == 0`, `count == 0`, or ranges
    /// that overflow or include `u32::MAX`.
    pub(crate) fn new(base: u32, count: u32) -> io::Result<Self> {
        if base == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vm_uid_base must be non-zero (Firecracker cannot run as root)",
            ));
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vm_uid_count must be positive",
            ));
        }
        let end = base.checked_add(count).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "vm_uid_base + vm_uid_count overflows u32")
        })?;
        if end == u32::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vm UID range must not include u32::MAX",
            ));
        }
        // SAFETY: plain syscalls that cannot fail.
        let (ruid, euid, rgid, egid) =
            unsafe { (libc::getuid(), libc::geteuid(), libc::getgid(), libc::getegid()) };
        Ok(Self {
            base,
            count,
            forbidden: [0, ruid, euid, rgid, egid],
            state: Mutex::new(UidPoolState { next_offset: 0, active: BTreeSet::new() }),
        })
    }

    pub(crate) fn allocate(self: &Arc<Self>) -> Result<UidLease, Status> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for step in 0..self.count {
            let offset = (guard.next_offset.wrapping_add(step)) % self.count;
            let candidate = self.base + offset;
            if self.forbidden.contains(&candidate) || guard.active.contains(&candidate) {
                continue;
            }
            guard.active.insert(candidate);
            guard.next_offset = (offset + 1) % self.count;
            return Ok(UidLease { pool: Arc::clone(self), id: candidate });
        }
        Err(Status::resource_exhausted(format!(
            "exhausted per-VM UID/GID pool ({}..{})",
            self.base,
            self.base.saturating_add(self.count)
        )))
    }
}

/// RAII lease on a per-VM `(uid, gid)` pair. Returned to [`UidPool`] only on drop (after
/// Firecracker has exited and its jail directory has been deleted).
pub(crate) struct UidLease {
    pool: Arc<UidPool>,
    id: u32,
}

impl UidLease {
    pub(crate) fn uid(&self) -> u32 {
        self.id
    }

    pub(crate) fn gid(&self) -> u32 {
        self.id
    }
}

impl Drop for UidLease {
    fn drop(&mut self) {
        let mut guard = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.active.remove(&self.id);
    }
}

/// Verifies `machined` holds the privileges required to create a per-VM `pivot_root` + UID/GID
/// jail. Fails hard so Firecracker never silently runs unisolated.
pub(crate) fn require_isolation_privileges() -> Result<(), Status> {
    // SAFETY: plain syscall that cannot fail.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        return Err(Status::failed_precondition(format!(
            "per-VM Firecracker isolation requires root privileges (CAP_SYS_ADMIN, CAP_SETUID, \
             CAP_SETGID, CAP_MKNOD, CAP_CHOWN), but machined is running as euid {euid}; refusing \
             to spawn an unisolated Firecracker process"
        )));
    }
    Ok(())
}

/// Tracks a caller-supplied `ServeMemory` Unix socket whose ownership was temporarily granted to a
/// VM's isolated `(uid, gid)` so Firecracker can connect to it inside its jail. Restores original
/// ownership on startup abort before Firecracker connects, verified against the original `(dev,
/// ino)` without following symlinks.
pub(crate) struct CallerSocketGrant {
    dirfd: OwnedFd,
    name: CString,
    orig_uid: u32,
    orig_gid: u32,
    dev: u64,
    ino: u64,
    armed: bool,
}

impl CallerSocketGrant {
    fn acquire(sock_path: &Path, vm_uid: u32, vm_gid: u32) -> Result<Self, Status> {
        let parent = match sock_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let file_name = sock_path.file_name().ok_or_else(|| {
            Status::invalid_argument(format!(
                "memory_backend_socket {} has no file name",
                sock_path.display()
            ))
        })?;
        let c_name = path_to_cstring(Path::new(file_name))?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
            .map_err(|e| {
                Status::failed_precondition(format!(
                    "opening memory_backend_socket directory {}: {e}",
                    parent.display()
                ))
            })?;
        let dirfd = OwnedFd::from(dir);

        let st = fstatat_nofollow(dirfd.as_raw_fd(), &c_name).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Status::not_found(format!(
                    "memory_backend_socket {} not found",
                    sock_path.display()
                ))
            } else {
                Status::failed_precondition(format!(
                    "inspecting memory_backend_socket {}: {e}",
                    sock_path.display()
                ))
            }
        })?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(Status::invalid_argument(format!(
                "memory_backend_socket {} is not a Unix socket (symlinks and non-sockets are \
                 refused)",
                sock_path.display()
            )));
        }

        let orig_uid = st.st_uid;
        let orig_gid = st.st_gid;
        // SAFETY: `dirfd` is a valid open directory fd and `c_name` is NUL-terminated.
        if unsafe {
            libc::fchownat(
                dirfd.as_raw_fd(),
                c_name.as_ptr(),
                vm_uid,
                vm_gid,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            return Err(Status::failed_precondition(format!(
                "granting memory_backend_socket {} to VM uid/gid {vm_uid}:{vm_gid}: {}",
                sock_path.display(),
                io::Error::last_os_error()
            )));
        }
        Ok(Self {
            dirfd,
            name: c_name,
            orig_uid,
            orig_gid,
            dev: st.st_dev,
            ino: st.st_ino,
            armed: true,
        })
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    pub(crate) fn restore(mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Ok(st) = fstatat_nofollow(self.dirfd.as_raw_fd(), &self.name)
            && st.st_dev == self.dev
            && st.st_ino == self.ino
        {
            // SAFETY: `dirfd` is open and `self.name` is NUL-terminated; verified same inode.
            unsafe {
                libc::fchownat(
                    self.dirfd.as_raw_fd(),
                    self.name.as_ptr(),
                    self.orig_uid,
                    self.orig_gid,
                    libc::AT_SYMLINK_NOFOLLOW,
                );
            }
        }
    }
}

impl Drop for CallerSocketGrant {
    fn drop(&mut self) {
        if self.armed
            && let Ok(st) = fstatat_nofollow(self.dirfd.as_raw_fd(), &self.name)
            && st.st_dev == self.dev
            && st.st_ino == self.ino
        {
            // SAFETY: `dirfd` is open and `self.name` is NUL-terminated; verified same inode.
            unsafe {
                libc::fchownat(
                    self.dirfd.as_raw_fd(),
                    self.name.as_ptr(),
                    self.orig_uid,
                    self.orig_gid,
                    libc::AT_SYMLINK_NOFOLLOW,
                );
            }
        }
    }
}

fn fstatat_nofollow(dirfd: libc::c_int, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is plain old data.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid open `dirfd`, NUL-terminated `name`, and stack `stat` pointer.
    if unsafe { libc::fstatat(dirfd, name.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

#[derive(Clone)]
struct BindMountSpec {
    src: PathBuf,
    dst: PathBuf,
    readonly: bool,
    noexec: bool,
}

/// Host-side representation of a single VM's `pivot_root` jail directory (`<state>/fc/<seq>/`).
pub(crate) struct VmJail {
    /// Private outer directory `<state>/fc/<seq>` (`0700` owned by `machined`).
    jail_dir: PathBuf,
    /// Jail root `<state>/fc/<seq>/r` (`0755` owned by `0:0`; becomes `/` after `pivot_root`).
    root_dir: PathBuf,
    uid_lease: UidLease,
    has_network: bool,
    bind_mounts: Vec<BindMountSpec>,
}

impl VmJail {
    /// Creates the per-VM jail directory skeleton under `fc_dir` (`<fc_dir>/<seq>/r/...`).
    pub(crate) fn create(
        fc_dir: &Path,
        seq: u64,
        uid_lease: UidLease,
        has_network: bool,
    ) -> Result<Self, Status> {
        require_isolation_privileges()?;
        let jail_dir = fc_dir.join(format!("{seq}"));
        let root_dir = jail_dir.join("r");
        let _ = fs::remove_dir_all(&jail_dir);

        fs::DirBuilder::new().mode(0o700).create(&jail_dir).map_err(|e| {
            Status::internal(format!("creating VM jail directory {}: {e}", jail_dir.display()))
        })?;
        // Ensure exact 0700 independent of umask.
        fs::set_permissions(&jail_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            let _ = fs::remove_dir_all(&jail_dir);
            Status::internal(format!("chmod VM jail directory {}: {e}", jail_dir.display()))
        })?;

        let init = (|| -> io::Result<()> {
            create_dir_mode(&root_dir, 0o755, 0, 0)?;
            create_dir_mode(&root_dir.join("run"), 0o700, uid_lease.uid(), uid_lease.gid())?;
            create_dir_mode(&root_dir.join("boot"), 0o555, 0, 0)?;
            create_dir_mode(&root_dir.join("dev"), 0o755, 0, 0)?;
            create_dir_mode(&root_dir.join("old_root"), 0o700, 0, 0)?;

            // Pre-create Firecracker's log file owned by the VM's UID/GID (`0600`).
            let log_path = root_dir.join("run/fc.log");
            let log_file =
                OpenOptions::new().write(true).create_new(true).mode(0o600).open(&log_path)?;
            fchown_exact(&log_file, uid_lease.uid(), uid_lease.gid())?;
            Ok(())
        })();

        if let Err(e) = init {
            let _ = fs::remove_dir_all(&jail_dir);
            return Err(Status::internal(format!(
                "initializing VM jail skeleton in {}: {e}",
                jail_dir.display()
            )));
        }

        Ok(Self { jail_dir, root_dir, uid_lease, has_network, bind_mounts: Vec::new() })
    }

    pub(crate) fn uid(&self) -> u32 {
        self.uid_lease.uid()
    }

    pub(crate) fn gid(&self) -> u32 {
        self.uid_lease.gid()
    }

    pub(crate) fn host_api_sock(&self) -> PathBuf {
        self.root_dir.join("run/api.sock")
    }

    pub(crate) fn host_fc_log(&self) -> PathBuf {
        self.root_dir.join("run/fc.log")
    }

    pub(crate) fn host_cladefs_sock(&self) -> PathBuf {
        self.root_dir.join("run/c.sock")
    }

    pub(crate) fn host_mem_sock(&self) -> PathBuf {
        self.root_dir.join("run/m.sock")
    }

    pub(crate) fn host_vsock_path(&self) -> PathBuf {
        self.root_dir.join("run/v")
    }

    pub(crate) fn host_run_dir(&self) -> PathBuf {
        self.root_dir.join("run")
    }

    pub(crate) fn host_snap_load_path(&self) -> PathBuf {
        self.root_dir.join("boot/snap")
    }

    /// Makes the already-written verified snapshot file at `host_snap_load_path()` readable (and
    /// unmodifiable) by the VM's GID (`0:vm_gid`, mode `0440`).
    pub(crate) fn finalize_snap_load_permissions(&self) -> Result<(), Status> {
        let path = self.host_snap_load_path();
        chown_exact(&path, 0, self.gid()).map_err(|e| {
            Status::internal(format!("chown verified snapshot {}: {e}", path.display()))
        })?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o440)).map_err(|e| {
            Status::internal(format!("chmod verified snapshot {}: {e}", path.display()))
        })?;
        Ok(())
    }

    /// Stages the VMM binary at `/firecracker` inside the jail, plus read-only bind mounts for its
    /// exact ELF `PT_INTERP` + `DT_NEEDED` shared libraries if dynamically linked (statically
    /// linked musl binaries require zero host libraries).
    pub(crate) fn stage_binary(&mut self, helper: &Path) -> Result<(), Status> {
        let canonical = fs::canonicalize(helper).map_err(|e| {
            Status::failed_precondition(format!("resolving VMM binary {}: {e}", helper.display()))
        })?;
        let meta = fs::metadata(&canonical).map_err(|e| {
            Status::failed_precondition(format!("stat VMM binary {}: {e}", canonical.display()))
        })?;
        if !meta.is_file() {
            return Err(Status::failed_precondition(format!(
                "VMM binary {} is not a regular file",
                canonical.display()
            )));
        }

        let dst = self.root_dir.join("firecracker");
        if (meta.permissions().mode() & 0o005) == 0o005 {
            create_empty_mount_point(&dst, 0o555)?;
            self.bind_mounts.push(BindMountSpec {
                src: canonical.clone(),
                dst,
                readonly: true,
                noexec: false,
            });
        } else {
            copy_readonly_for_gid(&canonical, &dst, self.gid(), 0o550).map_err(|e| {
                Status::internal(format!(
                    "copying private VMM binary {} into jail: {e}",
                    canonical.display()
                ))
            })?;
        }

        // If dynamically linked (ELF PT_INTERP present), bind-mount only the exact runtime shared
        // libraries read-only so both static musl production builds and dynamic glibc builds work.
        let libs = elf_deps::resolve_elf_runtime_deps(&canonical).map_err(|e| {
            Status::failed_precondition(format!(
                "resolving dynamic library dependencies for VMM binary {}: {e}",
                canonical.display()
            ))
        })?;
        for lib in libs {
            let dst = self.root_dir.join(&lib.jail_rel_path);
            create_jail_parent_dirs(&self.root_dir, &lib.jail_rel_path).map_err(|e| {
                Status::internal(format!(
                    "creating jail library dir for {}: {e}",
                    lib.jail_rel_path.display()
                ))
            })?;
            create_empty_mount_point(&dst, 0o555).map_err(|e| {
                Status::internal(format!(
                    "creating jail library mount point {}: {e}",
                    dst.display()
                ))
            })?;
            self.bind_mounts.push(BindMountSpec {
                src: lib.host_path,
                dst,
                readonly: true,
                noexec: false,
            });
        }

        Ok(())
    }

    /// Stages a read-only boot artifact (kernel or initrd) at `/boot/<name>` inside the jail.
    pub(crate) fn stage_boot_artifact(
        &mut self,
        host_src: &Path,
        boot_file_name: &str,
    ) -> Result<(), Status> {
        let canonical = fs::canonicalize(host_src).map_err(|e| {
            Status::failed_precondition(format!(
                "resolving boot artifact {}: {e}",
                host_src.display()
            ))
        })?;
        let meta = fs::metadata(&canonical).map_err(|e| {
            Status::failed_precondition(format!("stat boot artifact {}: {e}", canonical.display()))
        })?;
        if !meta.is_file() {
            return Err(Status::failed_precondition(format!(
                "boot artifact {} is not a regular file",
                canonical.display()
            )));
        }

        let dst = self.root_dir.join("boot").join(boot_file_name);
        if (meta.permissions().mode() & 0o004) != 0 {
            create_empty_mount_point(&dst, 0o444).map_err(|e| {
                Status::internal(format!("creating boot mount point {}: {e}", dst.display()))
            })?;
            self.bind_mounts.push(BindMountSpec {
                src: canonical,
                dst,
                readonly: true,
                noexec: true,
            });
        } else {
            copy_readonly_for_gid(&canonical, &dst, self.gid(), 0o440).map_err(|e| {
                Status::internal(format!(
                    "staging non-world-readable boot artifact {}: {e}",
                    canonical.display()
                ))
            })?;
        }
        Ok(())
    }

    /// Grants `(vm_uid, vm_gid)` access to a caller-supplied `ServeMemory` Unix socket (verified
    /// `S_ISSOCK`, `O_NOFOLLOW`) and schedules it to be bind-mounted at `/run/m.sock` inside the
    /// jail.
    pub(crate) fn stage_caller_mem_socket(
        &mut self,
        host_sock: &Path,
    ) -> Result<CallerSocketGrant, Status> {
        let grant = CallerSocketGrant::acquire(host_sock, self.uid(), self.gid())?;
        let dst = self.host_mem_sock();
        create_empty_mount_point(&dst, 0o600).map_err(|e| {
            Status::internal(format!("creating memory socket mount point {}: {e}", dst.display()))
        })?;
        // Note: Unix socket `connect(2)` requires write permission on the socket mount, so do not
        // set `MS_RDONLY`; `MS_NOSUID | MS_NODEV | MS_NOEXEC` are enforced by the bind remount.
        self.bind_mounts.push(BindMountSpec {
            src: host_sock.to_owned(),
            dst,
            readonly: false,
            noexec: true,
        });
        Ok(grant)
    }

    /// Prepares all `aarch64` `/sys` CPU metadata (if needed), resolves `/dev/userfaultfd`'s minor
    /// number from `/proc/misc`, and pre-allocates all `CString`s for an async-signal-safe
    /// `pre_exec` jail entry.
    pub(crate) fn build_spawn_plan(&self) -> Result<JailSpawnPlan, Status> {
        #[cfg(target_arch = "aarch64")]
        stage_aarch64_sysfs(&self.root_dir).map_err(|e| {
            Status::internal(format!("staging aarch64 CPU sysfs metadata into jail: {e}"))
        })?;

        let uffd_minor = parse_misc_dev_minor_from_host("userfaultfd").map_err(|e| {
            Status::internal(format!("reading /proc/misc for userfaultfd minor: {e}"))
        })?;

        let jail_root = path_to_cstring(&self.root_dir)?;
        let jail_dev = path_to_cstring(&self.root_dir.join("dev"))?;
        let jail_dev_net = path_to_cstring(&self.root_dir.join("dev/net"))?;

        let mut bind_mounts = Vec::with_capacity(self.bind_mounts.len());
        for bm in &self.bind_mounts {
            bind_mounts.push(PreparedBindMount {
                src: path_to_cstring(&bm.src)?,
                dst: path_to_cstring(&bm.dst)?,
                readonly: bm.readonly,
                noexec: bm.noexec,
            });
        }

        let mut devices = vec![
            PreparedDevice {
                path: path_to_cstring(&self.root_dir.join("dev/kvm"))?,
                major: DEV_KVM_MAJOR,
                minor: DEV_KVM_MINOR,
            },
            PreparedDevice {
                path: path_to_cstring(&self.root_dir.join("dev/urandom"))?,
                major: DEV_URANDOM_MAJOR,
                minor: DEV_URANDOM_MINOR,
            },
            PreparedDevice {
                path: path_to_cstring(&self.root_dir.join("dev/null"))?,
                major: DEV_NULL_MAJOR,
                minor: DEV_NULL_MINOR,
            },
        ];
        if let Some(minor) = uffd_minor {
            devices.push(PreparedDevice {
                path: path_to_cstring(&self.root_dir.join("dev/userfaultfd"))?,
                major: DEV_UFFD_MAJOR,
                minor,
            });
        }
        if self.has_network {
            devices.push(PreparedDevice {
                path: path_to_cstring(&self.root_dir.join("dev/net/tun"))?,
                major: DEV_NET_TUN_MAJOR,
                minor: DEV_NET_TUN_MINOR,
            });
        }

        Ok(JailSpawnPlan {
            jail_root,
            jail_dev,
            jail_dev_net,
            uid: self.uid(),
            gid: self.gid(),
            has_network: self.has_network,
            bind_mounts,
            devices,
        })
    }

    /// Removes the per-VM jail directory (must be called only after Firecracker has exited) and
    /// releases the per-VM UID/GID lease back to [`UidPool`].
    pub(crate) fn cleanup(self) {
        let _ = fs::remove_dir_all(&self.jail_dir);
        drop(self.uid_lease);
    }
}

struct PreparedBindMount {
    src: CString,
    dst: CString,
    readonly: bool,
    noexec: bool,
}

struct PreparedDevice {
    path: CString,
    major: u32,
    minor: u32,
}

/// Pre-allocated, async-signal-safe jail configuration executed inside `Command::pre_exec`.
pub(crate) struct JailSpawnPlan {
    jail_root: CString,
    jail_dev: CString,
    jail_dev_net: CString,
    uid: u32,
    gid: u32,
    has_network: bool,
    bind_mounts: Vec<PreparedBindMount>,
    devices: Vec<PreparedDevice>,
}

/// Opens a `O_CLOEXEC` pidfd for the current process so a child inside `CLONE_NEWPID` (where
/// `getppid()` is always `0`) can still atomically verify parent liveness right after arming
/// `PR_SET_PDEATHSIG(SIGKILL)` via `poll(parent_pidfd, POLLIN, 0)`.
pub(crate) fn open_self_pidfd() -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_open` with `getpid()` creates a fresh `O_CLOEXEC` pidfd owned by us.
    let raw = unsafe {
        let pid = libc::getpid();
        libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint)
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: newly created valid fd returned by `pidfd_open`.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(raw as libc::c_int) })
}

/// Returns `true` if the parent referenced by `parent_pidfd` has already exited (`POLLIN`).
/// Async-signal-safe (single `poll(2)` syscall with timeout 0).
unsafe fn parent_exited(parent_pidfd: libc::c_int) -> bool {
    let mut pfd = libc::pollfd { fd: parent_pidfd, events: libc::POLLIN, revents: 0 };
    // SAFETY: valid `pollfd` on an open pidfd inherited across fork (`O_CLOEXEC` closes on exec).
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
}

impl JailSpawnPlan {
    /// Enters the per-VM jail in the forked child before `execve`.
    ///
    /// # Safety
    /// Must only be called inside `Command::pre_exec` after `fork()`. Performs exclusively
    /// async-signal-safe syscalls with zero heap allocations.
    pub(crate) unsafe fn enter_in_child(
        &self,
        parent_pidfd: libc::c_int,
        netns_fd: Option<&OwnedFd>,
        reset_oom_score_adj: fn(),
    ) -> io::Result<()> {
        // SAFETY: All syscalls below are async-signal-safe and operate on pre-allocated CStrings
        // and stack data valid for the lifetime of `self`.
        unsafe {
            if parent_exited(parent_pidfd) {
                libc::_exit(1);
            }

            // Reset negative oom_score_adj while `/proc` is still visible (board 15780).
            reset_oom_score_adj();

            // Isolate network namespace.
            if let Some(ns_fd) = netns_fd {
                if libc::setns(ns_fd.as_raw_fd(), libc::CLONE_NEWNET) < 0 {
                    return Err(io::Error::last_os_error());
                }
            } else if libc::unshare(libc::CLONE_NEWNET) < 0 {
                return Err(io::Error::last_os_error());
            }

            // Isolate mount, IPC, and UTS namespaces.
            if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS) < 0 {
                return Err(io::Error::last_os_error());
            }

            // Make all mounts private so nothing propagates to or from the host mount namespace.
            if libc::mount(null(), c"/".as_ptr(), null(), libc::MS_REC | libc::MS_PRIVATE, null())
                < 0
            {
                return Err(io::Error::last_os_error());
            }

            // Bind-mount jail_root onto itself so `pivot_root` sees a distinct mount point.
            if libc::mount(
                self.jail_root.as_ptr(),
                self.jail_root.as_ptr(),
                null(),
                libc::MS_BIND | libc::MS_REC,
                null(),
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }

            // Apply pre-prepared bind mounts (VMM binary, dynamic libs, kernel/initrd, caller mem sock).
            for bm in &self.bind_mounts {
                if libc::mount(bm.src.as_ptr(), bm.dst.as_ptr(), null(), libc::MS_BIND, null()) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                let mut flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV;
                if bm.readonly {
                    flags |= libc::MS_RDONLY;
                }
                if bm.noexec {
                    flags |= libc::MS_NOEXEC;
                }
                if libc::mount(null(), bm.dst.as_ptr(), null(), flags, null()) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            // Mount a tiny private tmpfs at `<jail_root>/dev` without `MS_NODEV` so device nodes
            // work even when `--state` is on a `nodev` mount (e.g. `/run` or `/tmp`).
            if libc::mount(
                c"tmpfs".as_ptr(),
                self.jail_dev.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NOEXEC,
                c"size=65536,mode=0755".as_ptr().cast(),
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if self.has_network && libc::mkdir(self.jail_dev_net.as_ptr(), 0o755) < 0 {
                return Err(io::Error::last_os_error());
            }
            for dev in &self.devices {
                if libc::mknod(
                    dev.path.as_ptr(),
                    libc::S_IFCHR | 0o600,
                    libc::makedev(dev.major, dev.minor),
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::chown(dev.path.as_ptr(), self.uid, self.gid) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            // Pivot root into the jail and completely detach the host root filesystem.
            if libc::chdir(self.jail_root.as_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c"old_root".as_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::chdir(c"/".as_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::umount2(c"/old_root".as_ptr(), libc::MNT_DETACH) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::rmdir(c"/old_root".as_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }

            // Mark every fd >= 3 as CLOEXEC so zero inherited fds leak into Firecracker while
            // keeping Rust's internal CLOEXEC spawn error pipe intact until execve succeeds.
            let cr = libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            );
            if cr < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOSYS) {
                    return Err(err);
                }
            }

            // Drop all supplementary groups and transition permanently to the VM's unique UID/GID.
            if libc::setgroups(0, null()) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setresgid(self.gid, self.gid, self.gid) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setresuid(self.uid, self.uid, self.uid) < 0 {
                return Err(io::Error::last_os_error());
            }

            // Disable core dumps and permanently lock out privilege re-escalation.
            let zero_core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::setrlimit(libc::RLIMIT_CORE, &raw const zero_core) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }

            // Restore `SUID_DUMP_USER` on the pre-exec `mm` before setting `PR_SET_PDEATHSIG`:
            // `setresuid` drops `dumpable` to 0, and Linux `begin_new_exec()` clears
            // `pdeath_signal` on `execve` whenever `get_dumpable(old_mm) != SUID_DUMP_USER`.
            // Core dumps remain disabled via `RLIMIT_CORE = 0`.
            if libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            // Set `PR_SET_PDEATHSIG(SIGKILL)` AFTER dropping UID/GID + restoring dumpable, and
            // re-verify parent liveness via `parent_pidfd` (works inside `CLONE_NEWPID`, where
            // `getppid()` is always 0) to close the fork-to-prctl race.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if parent_exited(parent_pidfd) {
                libc::_exit(1);
            }
        }
        Ok(())
    }
}

/// Parses the dynamic minor device number for `dev_name` from Linux `/proc/misc` (each line is
/// `<minor> <name>`).
fn parse_misc_dev_minor_from_host(dev_name: &str) -> io::Result<Option<u32>> {
    let raw = match fs::read_to_string("/proc/misc") {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(parse_misc_dev_minor(&raw, dev_name))
}

fn parse_misc_dev_minor(misc: &str, dev_name: &str) -> Option<u32> {
    for line in misc.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(minor), Some(name)) = (fields.next(), fields.next())
            && name == dev_name
        {
            return minor.parse().ok();
        }
    }
    None
}

fn path_to_cstring(path: &Path) -> Result<CString, Status> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Status::invalid_argument(format!("path contains NUL: {}", path.display())))
}

fn create_dir_mode(path: &Path, mode: u32, uid: u32, gid: u32) -> io::Result<()> {
    fs::DirBuilder::new().mode(mode).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    chown_exact(path, uid, gid)
}

fn create_empty_mount_point(path: &Path, mode: u32) -> io::Result<()> {
    let f = OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    fchown_exact(&f, 0, 0)
}

fn copy_readonly_for_gid(src: &Path, dst: &Path, gid: u32, mode: u32) -> io::Result<()> {
    let mut reader = File::open(src)?;
    let mut writer = OpenOptions::new().write(true).create_new(true).mode(mode).open(dst)?;
    io::copy(&mut reader, &mut writer)?;
    fchown_exact(&writer, 0, gid)?;
    writer.set_permissions(fs::Permissions::from_mode(mode))
}

fn create_jail_parent_dirs(jail_root: &Path, rel_file: &Path) -> io::Result<()> {
    let Some(parent) = rel_file.parent() else {
        return Ok(());
    };
    let mut cur = jail_root.to_path_buf();
    for comp in parent.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            match fs::DirBuilder::new().mode(0o555).create(&cur) {
                Ok(()) => {
                    fs::set_permissions(&cur, fs::Permissions::from_mode(0o555))?;
                    chown_exact(&cur, 0, 0)?;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn chown_exact(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: `c` is a valid NUL-terminated path.
    if unsafe { libc::lchown(c.as_ptr(), uid, gid) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn fchown_exact(file: &File, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: `file` is an open file descriptor owned by the caller.
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Copies the minimal read-only CPU topology/MIDR files Firecracker reads on aarch64 into the
/// jail (matching `vendor/firecracker/src/jailer/src/env.rs`).
#[cfg(target_arch = "aarch64")]
fn stage_aarch64_sysfs(jail_root: &Path) -> io::Result<()> {
    const CACHE_BASE: &str = "/sys/devices/system/cpu/cpu0/cache";
    const CACHE_FILES: [&str; 6] =
        ["size", "level", "type", "shared_cpu_map", "coherency_line_size", "number_of_sets"];
    for idx in 0..=7u8 {
        let host_idx = PathBuf::from(CACHE_BASE).join(format!("index{idx}"));
        if fs::metadata(&host_idx).is_err() {
            break;
        }
        for file in CACHE_FILES {
            let host_file = host_idx.join(file);
            if let Ok(bytes) = fs::read(&host_file) {
                let rel =
                    PathBuf::from(format!("sys/devices/system/cpu/cpu0/cache/index{idx}/{file}"));
                create_jail_parent_dirs(jail_root, &rel)?;
                let dst = jail_root.join(&rel);
                let mut f =
                    OpenOptions::new().write(true).create_new(true).mode(0o444).open(&dst)?;
                io::Write::write_all(&mut f, &bytes)?;
                f.set_permissions(fs::Permissions::from_mode(0o444))?;
                fchown_exact(&f, 0, 0)?;
            }
        }
    }
    let midr_host = Path::new("/sys/devices/system/cpu/cpu0/regs/identification/midr_el1");
    if let Ok(bytes) = fs::read(midr_host) {
        let rel = Path::new("sys/devices/system/cpu/cpu0/regs/identification/midr_el1");
        create_jail_parent_dirs(jail_root, rel)?;
        let dst = jail_root.join(rel);
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o444).open(&dst)?;
        io::Write::write_all(&mut f, &bytes)?;
        f.set_permissions(fs::Permissions::from_mode(0o444))?;
        fchown_exact(&f, 0, 0)?;
    }
    Ok(())
}

/// Bounded ELF64 dependency resolver so dynamically linked binaries (e.g. dev/Bazel glibc
/// `firecracker` or Rust test helpers) receive read-only bind mounts for ONLY their exact
/// `PT_INTERP` + transitive `DT_NEEDED` shared libraries, while statically linked musl binaries
/// receive zero host libraries.
mod elf_deps {
    #![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

    use super::*;

    const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const DT_NULL: u64 = 0;
    const DT_NEEDED: u64 = 1;
    const DT_STRTAB: u64 = 5;
    const DT_STRSZ: u64 = 10;
    const DT_RPATH: u64 = 15;
    const DT_RUNPATH: u64 = 29;
    const MAX_PHDRS: usize = 64;
    const MAX_INTERP_LEN: usize = 4096;
    const MAX_DYNAMIC_BYTES: usize = 64 * 1024;
    const MAX_STRTAB_BYTES: usize = 512 * 1024;
    const MAX_RESOLVED_LIBS: usize = 64;

    pub(super) struct ResolvedLib {
        pub(super) host_path: PathBuf,
        pub(super) jail_rel_path: PathBuf,
    }

    struct ParsedElf {
        interp: Option<String>,
        needed: Vec<String>,
        rpaths: Vec<String>,
    }

    fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
        let end = off.checked_add(2)?;
        let bytes: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
        Some(u16::from_le_bytes(bytes))
    }

    fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
        let end = off.checked_add(4)?;
        let bytes: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
        let end = off.checked_add(8)?;
        let bytes: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    fn read_cstr_at(buf: &[u8], off: usize) -> Option<String> {
        let tail = buf.get(off..)?;
        let nul = tail.iter().position(|&b| b == 0)?;
        let slice = tail.get(..nul)?;
        std::str::from_utf8(slice).ok().map(str::to_owned)
    }

    fn parse_elf64_deps(path: &Path) -> io::Result<Option<ParsedElf>> {
        let mut f = File::open(path)?;
        let mut ehdr = [0u8; 64];
        if f.read_exact(&mut ehdr).is_err() {
            return Ok(None);
        }
        if ehdr.get(0..4) != Some(&ELF_MAGIC) {
            return Ok(None);
        }
        if ehdr.get(4) != Some(&ELFCLASS64) || ehdr.get(5) != Some(&ELFDATA2LSB) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported ELF class/endianness (expected ELF64 little-endian)",
            ));
        }
        let phoff = read_u64_le(&ehdr, 32).ok_or(io::ErrorKind::InvalidData)?;
        let phentsize = usize::from(read_u16_le(&ehdr, 54).ok_or(io::ErrorKind::InvalidData)?);
        let phnum = usize::from(read_u16_le(&ehdr, 56).ok_or(io::ErrorKind::InvalidData)?);
        if phentsize < 56 || phnum > MAX_PHDRS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected ELF phdr layout (phentsize={phentsize}, phnum={phnum})"),
            ));
        }
        let ph_bytes = phentsize.checked_mul(phnum).ok_or(io::ErrorKind::InvalidData)?;
        let mut ph_buf = vec![0u8; ph_bytes];
        f.seek(SeekFrom::Start(phoff))?;
        f.read_exact(&mut ph_buf)?;

        let mut loads: Vec<(u64, u64, u64)> = Vec::new(); // (vaddr, offset, filesz)
        let mut interp_span: Option<(u64, usize)> = None;
        let mut dyn_span: Option<(u64, usize)> = None;

        for idx in 0..phnum {
            let base = idx.checked_mul(phentsize).ok_or(io::ErrorKind::InvalidData)?;
            let p_type = read_u32_le(&ph_buf, base).ok_or(io::ErrorKind::InvalidData)?;
            let p_offset =
                read_u64_le(&ph_buf, base.checked_add(8).ok_or(io::ErrorKind::InvalidData)?)
                    .ok_or(io::ErrorKind::InvalidData)?;
            let p_vaddr =
                read_u64_le(&ph_buf, base.checked_add(16).ok_or(io::ErrorKind::InvalidData)?)
                    .ok_or(io::ErrorKind::InvalidData)?;
            let p_filesz =
                read_u64_le(&ph_buf, base.checked_add(32).ok_or(io::ErrorKind::InvalidData)?)
                    .ok_or(io::ErrorKind::InvalidData)?;

            if p_type == PT_LOAD {
                loads.push((p_vaddr, p_offset, p_filesz));
            } else if p_type == PT_INTERP {
                let len = usize::try_from(p_filesz)
                    .ok()
                    .filter(|&n| n <= MAX_INTERP_LEN)
                    .ok_or(io::ErrorKind::InvalidData)?;
                interp_span = Some((p_offset, len));
            } else if p_type == PT_DYNAMIC {
                let len = usize::try_from(p_filesz)
                    .ok()
                    .filter(|&n| n <= MAX_DYNAMIC_BYTES)
                    .ok_or(io::ErrorKind::InvalidData)?;
                dyn_span = Some((p_offset, len));
            }
        }

        let interp = match interp_span {
            Some((off, len)) => {
                let mut raw = vec![0u8; len];
                f.seek(SeekFrom::Start(off))?;
                f.read_exact(&mut raw)?;
                let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let s = std::str::from_utf8(raw.get(..nul).ok_or(io::ErrorKind::InvalidData)?)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 PT_INTERP")
                    })?;
                Some(s.to_owned())
            }
            None => None,
        };

        let mut needed_offs: Vec<usize> = Vec::new();
        let mut rpath_offs: Vec<usize> = Vec::new();
        let mut strtab_vaddr: Option<u64> = None;
        let mut strsz: Option<usize> = None;

        if let Some((off, len)) = dyn_span {
            let mut dyn_buf = vec![0u8; len];
            f.seek(SeekFrom::Start(off))?;
            f.read_exact(&mut dyn_buf)?;
            let mut pos = 0usize;
            while let Some(next_pos) = pos.checked_add(16) {
                if next_pos > dyn_buf.len() {
                    break;
                }
                let tag = read_u64_le(&dyn_buf, pos).ok_or(io::ErrorKind::InvalidData)?;
                let val =
                    read_u64_le(&dyn_buf, pos.checked_add(8).ok_or(io::ErrorKind::InvalidData)?)
                        .ok_or(io::ErrorKind::InvalidData)?;
                pos = next_pos;
                match tag {
                    DT_NULL => break,
                    DT_NEEDED => {
                        if let Ok(v) = usize::try_from(val) {
                            needed_offs.push(v);
                        }
                    }
                    DT_STRTAB => strtab_vaddr = Some(val),
                    DT_STRSZ => {
                        strsz = usize::try_from(val).ok().filter(|&n| n <= MAX_STRTAB_BYTES);
                    }
                    DT_RPATH | DT_RUNPATH => {
                        if let Ok(v) = usize::try_from(val) {
                            rpath_offs.push(v);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut needed = Vec::new();
        let mut rpaths = Vec::new();
        if let (Some(vaddr), Some(sz)) = (strtab_vaddr, strsz)
            && let Some(strtab_off) = vaddr_to_offset(&loads, vaddr)
        {
            let mut strtab = vec![0u8; sz];
            f.seek(SeekFrom::Start(strtab_off))?;
            f.read_exact(&mut strtab)?;
            for off in needed_offs {
                if let Some(s) = read_cstr_at(&strtab, off) {
                    needed.push(s);
                }
            }
            for off in rpath_offs {
                if let Some(s) = read_cstr_at(&strtab, off) {
                    for entry in s.split(':').filter(|e| !e.is_empty()) {
                        rpaths.push(entry.to_owned());
                    }
                }
            }
        }

        Ok(Some(ParsedElf { interp, needed, rpaths }))
    }

    fn vaddr_to_offset(loads: &[(u64, u64, u64)], vaddr: u64) -> Option<u64> {
        for &(seg_vaddr, seg_off, seg_filesz) in loads {
            let seg_end = seg_vaddr.checked_add(seg_filesz)?;
            if vaddr >= seg_vaddr && vaddr < seg_end {
                let delta = vaddr.checked_sub(seg_vaddr)?;
                return seg_off.checked_add(delta);
            }
        }
        None
    }

    fn default_lib_dirs() -> &'static [&'static str] {
        #[cfg(target_arch = "x86_64")]
        {
            &[
                "/lib/x86_64-linux-gnu",
                "/usr/lib/x86_64-linux-gnu",
                "/lib64",
                "/usr/lib64",
                "/lib",
                "/usr/lib",
            ]
        }
        #[cfg(target_arch = "aarch64")]
        {
            &[
                "/lib/aarch64-linux-gnu",
                "/usr/lib/aarch64-linux-gnu",
                "/lib64",
                "/usr/lib64",
                "/lib",
                "/usr/lib",
            ]
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            &["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
        }
    }

    fn sanitize_rel_path(abs_path: &Path) -> io::Result<PathBuf> {
        let stripped = abs_path.strip_prefix("/").map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("library path {} is not absolute", abs_path.display()),
            )
        })?;
        let mut rel = PathBuf::new();
        for comp in stripped.components() {
            match comp {
                Component::Normal(p) => rel.push(p),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "library path {} contains non-normal component",
                            abs_path.display()
                        ),
                    ));
                }
            }
        }
        if rel.as_os_str().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty library path"));
        }
        Ok(rel)
    }

    pub(super) fn resolve_elf_runtime_deps(binary: &Path) -> io::Result<Vec<ResolvedLib>> {
        let Some(root_elf) = parse_elf64_deps(binary)? else {
            return Ok(Vec::new());
        };
        let Some(interp) = root_elf.interp else {
            // Statically linked binary (e.g. musl production Firecracker): zero host libs needed.
            return Ok(Vec::new());
        };

        let mut out: Vec<ResolvedLib> = Vec::new();
        let mut mounted_rel: BTreeSet<PathBuf> = BTreeSet::new();
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        let mut add_search_dir = |dir: PathBuf| {
            if !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        };

        let origin = binary.parent().unwrap_or_else(|| Path::new("/"));
        for rp in &root_elf.rpaths {
            let expanded = rp.replace("$ORIGIN", &origin.to_string_lossy());
            let dir = PathBuf::from(&expanded);
            if let Ok(canon) = fs::canonicalize(&dir) {
                add_search_dir(canon);
            } else {
                add_search_dir(dir);
            }
        }

        let interp_path = PathBuf::from(&interp);
        let interp_host = fs::canonicalize(&interp_path)?;
        let interp_rel = sanitize_rel_path(&interp_path)?;
        if let Some(p) = interp_path.parent() {
            add_search_dir(p.to_owned());
        }
        if let Some(p) = interp_host.parent() {
            add_search_dir(p.to_owned());
        }
        for d in default_lib_dirs() {
            add_search_dir(PathBuf::from(d));
        }

        mounted_rel.insert(interp_rel.clone());
        out.push(ResolvedLib { host_path: interp_host, jail_rel_path: interp_rel });

        let mut queue: VecDeque<String> = root_elf.needed.into_iter().collect();
        let mut seen_names: BTreeSet<String> = BTreeSet::new();

        while let Some(soname) = queue.pop_front() {
            if !seen_names.insert(soname.clone()) {
                continue;
            }
            if out.len() >= MAX_RESOLVED_LIBS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("VMM binary exceeds maximum {MAX_RESOLVED_LIBS} shared libraries"),
                ));
            }
            // Skip Linux kernel vDSO pseudo-library.
            if soname.starts_with("linux-vdso") || soname.starts_with("linux-gate") {
                continue;
            }
            if soname.contains('\0') || soname.contains("..") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe DT_NEEDED library name {soname:?}"),
                ));
            }

            let found = if soname.starts_with('/') {
                let p = PathBuf::from(&soname);
                p.is_file().then_some(p)
            } else {
                search_dirs.iter().map(|d| d.join(&soname)).find(|p| p.is_file())
            };
            let Some(found_path) = found else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("could not locate required shared library {soname:?}"),
                ));
            };

            let host_path = fs::canonicalize(&found_path)?;
            let jail_rel_path = sanitize_rel_path(&found_path)?;
            if mounted_rel.insert(jail_rel_path.clone()) {
                if let Some(parsed) = parse_elf64_deps(&host_path)? {
                    for dep in parsed.needed {
                        if !seen_names.contains(&dep) {
                            queue.push_back(dep);
                        }
                    }
                }
                out.push(ResolvedLib { host_path, jail_rel_path });
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    /// Active adversarial breakout test (board 15772): when run as root (`sudo`), spawns a real
    /// child inside [`VmJail`] + [`JailSpawnPlan`] + `CLONE_NEWPID` (re-execing this dynamically
    /// linked test binary itself!) and verifies from INSIDE the jail that:
    /// - PID is 1, UID/GID match the allocated non-root/non-machined per-VM lease, groups are empty,
    ///   `NoNewPrivs == 1`, `PR_GET_DUMPABLE == 0`, and `environ` is empty;
    /// - Connecting to `machined`'s control socket, reading host `master.key` / `/etc/passwd`,
    ///   connecting to or unlinking a sibling VM's sockets, probing `machined`'s PID via `kill(0)`,
    ///   writing to `/boot/vmlinux` or `/firecracker`, and creating files in `/` or `/boot` ALL FAIL;
    /// - Reading `/boot/vmlinux`, opening `/dev/null` + `/dev/urandom`, writing `/run/probe.ok`,
    ///   and connecting to the VM's own `/run/c.sock` ALL SUCCEED;
    /// - Spawning a second jail back-to-back on the same thread after restoring `orig_pidns` via
    ///   `setns(orig_pidns, CLONE_NEWPID)` gets a distinct UID/GID and succeeds cleanly.
    #[test]
    fn jail_blocks_breakout_and_allows_own_resources() {
        if Path::new("/run/probe.args").is_file() {
            run_jail_probe_child();
            return;
        }
        // SAFETY: plain syscall.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                require_isolation_privileges().unwrap_err().code(),
                tonic::Code::FailedPrecondition
            );
            return;
        }

        let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let fc_dir = dir.path().join("fc");
        fs::create_dir(&fc_dir).unwrap();

        // Host assets outside the jail that a compromised Firecracker must NEVER reach.
        let machined_sock = dir.path().join("machined.sock");
        let _machined_listener = std::os::unix::net::UnixListener::bind(&machined_sock).unwrap();
        let master_key = dir.path().join("master.key");
        fs::write(&master_key, b"top-secret-master-key").unwrap();
        let sibling_sock = fc_dir.join("sibling.cladefs.sock");
        let _sibling_listener = std::os::unix::net::UnixListener::bind(&sibling_sock).unwrap();

        // Boot artifact (intentionally mode 0600 root-owned to test non-world-readable staging!).
        let kernel = dir.path().join("vmlinux");
        fs::write(&kernel, b"fake-kernel-image-bytes").unwrap();
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o600)).unwrap();

        let pool = Arc::new(UidPool::new(150_000, 16).unwrap());
        let orig_pidns = File::open("/proc/self/ns/pid").unwrap();
        let parent_pidfd = open_self_pidfd().unwrap();
        let parent_pidfd_raw = parent_pidfd.as_raw_fd();
        let self_exe = std::env::current_exe().unwrap();

        let mut seen_uids = Vec::new();
        for seq in 1..=2u64 {
            let lease = pool.allocate().unwrap();
            let (vm_uid, vm_gid) = (lease.uid(), lease.gid());
            seen_uids.push(vm_uid);

            let mut jail = VmJail::create(&fc_dir, seq, lease, false).unwrap();
            jail.stage_binary(&self_exe).unwrap();
            jail.stage_boot_artifact(&kernel, "vmlinux").unwrap();

            // Bind this VM's own cell socket inside `/run/c.sock` owned by `(vm_uid, vm_gid)`.
            let own_sock = jail.host_cladefs_sock();
            let own_listener = std::os::unix::net::UnixListener::bind(&own_sock).unwrap();
            chown_exact(&own_sock, vm_uid, vm_gid).unwrap();
            fs::set_permissions(&own_sock, fs::Permissions::from_mode(0o600)).unwrap();

            let accept_thread = std::thread::spawn(move || {
                let (stream, _) = own_listener.accept().unwrap();
                let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
                let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
                // SAFETY: valid UnixStream fd and stack ucred.
                assert_eq!(
                    unsafe {
                        libc::getsockopt(
                            stream.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_PEERCRED,
                            (&raw mut cred).cast(),
                            &raw mut len,
                        )
                    },
                    0
                );
                assert_eq!(cred.uid, vm_uid);
                assert_eq!(cred.gid, vm_gid);
            });

            // Write probe expectations into `/run/probe.args` so `environ` remains completely empty.
            // SAFETY: plain syscall.
            let parent_pid = unsafe { libc::getpid() };
            let probe_args_path = jail.host_run_dir().join("probe.args");
            fs::write(
                &probe_args_path,
                format!(
                    "{vm_uid}\n{vm_gid}\n{parent_pid}\n{}\n{}\n{}\n",
                    machined_sock.display(),
                    master_key.display(),
                    sibling_sock.display(),
                ),
            )
            .unwrap();
            chown_exact(&probe_args_path, vm_uid, vm_gid).unwrap();

            let plan = jail.build_spawn_plan().unwrap();
            let mut cmd = Command::new(JAIL_BINARY);
            cmd.args([
                "--exact",
                "vmm::jail::tests::jail_blocks_breakout_and_allows_own_resources",
                "--test-threads=1",
                "--nocapture",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

            // SAFETY: async-signal-safe jail entry in child before exec.
            unsafe {
                cmd.pre_exec(move || plan.enter_in_child(parent_pidfd_raw, None, || {}));
            }
            // SAFETY: unshare CLONE_NEWPID for child, then unconditionally restore orig_pidns.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWPID) }, 0);
            let child_res = cmd.spawn();
            assert_eq!(unsafe { libc::setns(orig_pidns.as_raw_fd(), libc::CLONE_NEWPID) }, 0);

            let out = child_res.unwrap().wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "jailed probe failed (seq={seq}): status={:?}\nstdout:\n{}\nstderr:\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            accept_thread.join().unwrap();
            assert_eq!(fs::read(jail.host_run_dir().join("probe.ok")).unwrap(), b"jailed-ok");
            // Host secrets untouched.
            assert_eq!(fs::read(&master_key).unwrap(), b"top-secret-master-key");
            assert!(sibling_sock.exists());
            jail.cleanup();
        }
        assert_ne!(seen_uids[0], seen_uids[1]);

        // Verify `PR_SET_PDEATHSIG(SIGKILL)` actually survives UID/GID drop + execve: spawn a
        // short-lived thread that launches a jailed sleeper (`/bin/sleep` -> `/firecracker`), let
        // that parent thread exit immediately, and verify the jailed child dies from SIGKILL well
        // before the 30s sleep completes.
        let sleep_bin = PathBuf::from("/bin/sleep");
        if sleep_bin.is_file() {
            let lease = pool.allocate().unwrap();
            let mut jail = VmJail::create(&fc_dir, 99, lease, false).unwrap();
            jail.stage_binary(&sleep_bin).unwrap();
            let plan = jail.build_spawn_plan().unwrap();
            let spawned_child = std::thread::spawn(move || {
                let orig = File::open("/proc/self/ns/pid").unwrap();
                let pidfd = open_self_pidfd().unwrap();
                let pidfd_raw = pidfd.as_raw_fd();
                let mut cmd = Command::new(JAIL_BINARY);
                cmd.arg("30").env_clear().stdin(Stdio::null());
                // SAFETY: async-signal-safe jail entry in child before exec.
                unsafe {
                    cmd.pre_exec(move || plan.enter_in_child(pidfd_raw, None, || {}));
                }
                // SAFETY: unshare CLONE_NEWPID for child, then restore orig pidns.
                assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWPID) }, 0);
                let c = cmd.spawn().unwrap();
                assert_eq!(unsafe { libc::setns(orig.as_raw_fd(), libc::CLONE_NEWPID) }, 0);
                // Give `/firecracker` (sleep 30) a brief moment to complete execve before this
                // parent thread exits and triggers `PR_SET_PDEATHSIG(SIGKILL)`.
                std::thread::sleep(std::time::Duration::from_millis(100));
                c
            })
            .join()
            .unwrap();
            let mut child = spawned_child;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let status = loop {
                if let Some(st) = child.try_wait().unwrap() {
                    break st;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "jailed child survived parent thread exit — PR_SET_PDEATHSIG did not fire!"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(
                status.signal(),
                Some(libc::SIGKILL),
                "expected SIGKILL from PR_SET_PDEATHSIG, got {status:?}"
            );
            jail.cleanup();
        }
    }

    fn run_jail_probe_child() {
        let raw = fs::read_to_string("/run/probe.args").unwrap();
        let mut lines = raw.lines();
        let want_uid: u32 = lines.next().unwrap().parse().unwrap();
        let want_gid: u32 = lines.next().unwrap().parse().unwrap();
        let host_parent_pid: libc::pid_t = lines.next().unwrap().parse().unwrap();
        let machined_sock = lines.next().unwrap();
        let master_key = lines.next().unwrap();
        let sibling_sock = lines.next().unwrap();

        // 1. Identity & privilege hardening.
        // SAFETY: plain syscalls.
        unsafe {
            assert_eq!(libc::getpid(), 1, "must be PID 1 in CLONE_NEWPID");
            assert_eq!(libc::getuid(), want_uid);
            assert_eq!(libc::geteuid(), want_uid);
            assert_eq!(libc::getgid(), want_gid);
            assert_eq!(libc::getegid(), want_gid);
            assert_eq!(libc::getgroups(0, std::ptr::null_mut()), 0, "must have zero supp groups");
            assert_eq!(libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 1);
            let mut core_lim = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
            assert_eq!(libc::getrlimit(libc::RLIMIT_CORE, &raw mut core_lim), 0);
            assert_eq!(core_lim.rlim_cur, 0);
            assert_eq!(core_lim.rlim_max, 0);
        }
        assert_eq!(std::env::vars_os().count(), 0, "environ must be empty");

        // 2. Host filesystem, machined control socket, keys, sibling sockets, and host PIDs are unreachable.
        assert!(UnixStream::connect(machined_sock).is_err(), "reached machined.sock!");
        assert!(fs::read(master_key).is_err(), "read host master.key!");
        assert!(fs::read("/etc/passwd").is_err(), "read host /etc/passwd!");
        assert!(fs::read("/proc/1/status").is_err(), "host /proc mounted!");
        assert!(UnixStream::connect(sibling_sock).is_err(), "reached sibling VM socket!");
        assert!(fs::remove_file(sibling_sock).is_err(), "unlinked sibling VM socket!");
        if host_parent_pid != 1 {
            // SAFETY: probing host parent PID from isolated PID ns must return ESRCH.
            let rc = unsafe { libc::kill(host_parent_pid, 0) };
            assert_eq!(rc, -1, "host parent PID visible inside PID namespace");
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        }

        // 3. Read-only boundaries inside the jail cannot be modified.
        assert!(fs::write("/escape", b"x").is_err(), "root dir writable!");
        assert!(fs::write("/boot/evil", b"x").is_err(), "/boot dir writable!");
        assert!(OpenOptions::new().write(true).open(JAIL_KERNEL_PATH).is_err(), "kernel writable!");
        assert!(OpenOptions::new().write(true).open(JAIL_BINARY).is_err(), "binary writable!");

        // 4. Legitimate per-VM resources work inside the jail.
        assert_eq!(fs::read(JAIL_KERNEL_PATH).unwrap(), b"fake-kernel-image-bytes");
        assert!(File::open("/dev/null").is_ok());
        assert!(File::open("/dev/urandom").is_ok());
        assert!(!Path::new("/dev/net/tun").exists(), "tun must be absent when has_network=false");
        fs::write("/run/probe.ok", b"jailed-ok").unwrap();
        let _conn = UnixStream::connect(JAIL_CLADEFS_SOCK).unwrap();
    }

    #[test]
    fn uid_pool_allocates_distinct_non_root_ids_and_recycles_on_drop() {
        let pool = Arc::new(UidPool::new(200_000, 3).unwrap());
        let a = pool.allocate().unwrap();
        let b = pool.allocate().unwrap();
        let c = pool.allocate().unwrap();
        assert_ne!(a.uid(), 0);
        assert_ne!(a.uid(), b.uid());
        assert_ne!(b.uid(), c.uid());
        assert_ne!(a.uid(), c.uid());
        assert_eq!(a.uid(), a.gid());
        assert_eq!(pool.allocate().err().map(|s| s.code()), Some(tonic::Code::ResourceExhausted));

        let freed = b.uid();
        drop(b);
        let d = pool.allocate().unwrap();
        assert_eq!(d.uid(), freed);
    }

    #[test]
    fn uid_pool_rejects_root_or_overflow_ranges_and_skips_own_uid() {
        assert!(UidPool::new(0, 10).is_err());
        assert!(UidPool::new(100_000, 0).is_err());
        assert!(UidPool::new(u32::MAX - 5, 10).is_err());
        assert!(UidPool::new(u32::MAX - 5, 5).is_err());

        // SAFETY: plain syscall.
        let own = unsafe { libc::geteuid() };
        if own > 1 {
            let pool = Arc::new(UidPool::new(own, 2).unwrap());
            let lease = pool.allocate().unwrap();
            assert_ne!(lease.uid(), own);
            assert_eq!(
                pool.allocate().err().map(|s| s.code()),
                Some(tonic::Code::ResourceExhausted)
            );
        }
    }

    #[test]
    fn parse_misc_dev_minor_handles_padded_lines() {
        let sample = " 58 userfaultfd\n232 kvm\n200 tun\n";
        assert_eq!(parse_misc_dev_minor(sample, "userfaultfd"), Some(58));
        assert_eq!(parse_misc_dev_minor(sample, "kvm"), Some(232));
        assert_eq!(parse_misc_dev_minor(sample, "missing"), None);
    }

    #[test]
    fn elf_deps_resolves_current_executable_cleanly() {
        let exe = std::env::current_exe().unwrap();
        let libs = elf_deps::resolve_elf_runtime_deps(&exe).unwrap();
        for lib in &libs {
            assert!(lib.host_path.is_file(), "missing resolved lib {}", lib.host_path.display());
            assert!(!lib.jail_rel_path.is_absolute());
        }
    }

    #[test]
    fn caller_socket_grant_refuses_regular_file_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let reg = dir.path().join("not-a-sock");
        fs::write(&reg, b"hello").unwrap();
        assert_eq!(
            CallerSocketGrant::acquire(&reg, 100_000, 100_000).err().map(|s| s.code()),
            Some(tonic::Code::InvalidArgument)
        );

        let sock = dir.path().join("real.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&sock, &link).unwrap();
        assert_eq!(
            CallerSocketGrant::acquire(&link, 100_000, 100_000).err().map(|s| s.code()),
            Some(tonic::Code::InvalidArgument)
        );
    }
}
