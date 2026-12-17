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

mod fc_process;
mod fc_resources;
mod fc_restore;
mod fc_snapshot;

use std::io::Write;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::sync::{Mutex, watch};
use tonic::Status;

use super::cpu_template::{CpuTemplate, FirecrackerCpuConfig, HostCpu};
use super::{Ended, StartContext, errno_status, fc_http, jail, kvm_mmu};
use crate::{checks, proto};
use fc_process::{initial_put, read_fc_log_tail, wait_for_socket};
use fc_resources::{AutoMemCell, VmCleanup};

/// Default Firecracker vsock guest CID (Firecracker isolates each VM's vsock to its own UDS).
const GUEST_VSOCK_CID: u32 = 3;
/// Default `F_DISK` stream port used by cladefs Firecracker `cladefs` devices.
const CLADEFS_VSOCK_PORT: u32 = 0x4658_0000;
/// Alignment for backend-served `pmem` DAX windows (2 MiB).
const DAX_ALIGN: u64 = 2 << 20;
/// Timeout waiting for Firecracker to listen on its API Unix socket after spawn.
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
    /// What this VM's windows may cost its host's KVM (recorded in snapshot metadata).
    kvm: kvm_mmu::Exposure,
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
            Err(Status::cancelled("machine startup cancelled"))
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
            return Err(Status::cancelled("machine startup cancelled"));
        }
        let plan = checks::plan(&ctx.images, &spec)?;
        let host_cpu = if spec.nested_virtualization {
            HostCpu::probe_nested()?
        } else if plan.cpu_template == CpuTemplate::None {
            HostCpu::probe_cpuinfo_only()?
        } else {
            HostCpu::probe_with_kvm()?
        };
        let resolved_cpu =
            host_cpu.resolve_and_check(plan.cpu_template, spec.nested_virtualization)?;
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
        if dax_bytes > checks::MAX_DAX_WINDOW {
            return Err(Status::invalid_argument(format!(
                "root DAX window ({dax_bytes} bytes, inferred from cell capacity {cell_cap}) \
                 exceeds maximum {} bytes",
                checks::MAX_DAX_WINDOW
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
                .filter(|&sum| sum <= checks::MAX_DAX_WINDOW)
                .ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "combined root and extra_disks DAX windows exceed maximum {} bytes",
                        checks::MAX_DAX_WINDOW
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
        // checks::plan counted the windows it left to the cells' capacity as their least.
        checks::guest_ram_holds_windows(
            memory_bytes,
            std::iter::once(dax_bytes).chain(resolved_extras.iter().map(|&(_, _, win)| win)),
        )?;
        let kvm = kvm_mmu::Exposure::boot(total_dax_bytes, spec.nested_virtualization)?;
        kvm_mmu::host().check(kvm)?;

        let has_network = plan.network.is_some();
        let mut cleanup = VmCleanup::create(&ctx, has_network)?;
        let api_sock = cleanup.jail.host_api_sock();
        let fc_log = cleanup.jail.host_fc_log();
        let jail_run_dir = cleanup.jail.host_run_dir();
        let (vm_uid, vm_gid) = (cleanup.jail.uid(), cleanup.jail.gid());
        if let Err(e) = cleanup.jail.stage_binary(&ctx.helper) {
            cleanup.jail.cleanup();
            return Err(e);
        }
        if let Err(e) = cleanup.jail.stage_boot_artifact(&plan.kernel, "vmlinux") {
            cleanup.jail.cleanup();
            return Err(e);
        }
        if let Some(initrd) = &plan.initrd
            && let Err(e) = cleanup.jail.stage_boot_artifact(initrd, "initrd")
        {
            cleanup.jail.cleanup();
            return Err(e);
        }

        // Scope Firecracker's cladefsd VM socket exclusively to this VM's authorized cells
        // (root + extra_disks, with per-cell read_only enforcement) and own it `0600` by
        // `(vm_uid, vm_gid)` inside the VM's jail.
        if let Err(e) = cleanup
            .serve(
                &mut ctx,
                root_cell,
                resolved_extras.iter().map(|(disk, _, _)| disk),
                &spec.vsock_listen_ports,
            )
            .await
        {
            return cleanup.fail(e).await;
        }

        // Prepare memory backend: either bind-mount caller-provided ServeMemory socket into the
        // jail, or create an auto-managed ephemeral Kind::Memory cell served inside the jail.
        let caller_memory_backend = plan.memory_backend_socket.is_some();
        match plan.memory_backend_socket {
            Some(sock) => match cleanup.jail.stage_caller_mem_socket(&sock) {
                Ok(grant) => cleanup.caller_mem_grant = Some(grant),
                Err(e) => {
                    return cleanup.fail(e).await;
                }
            },
            None => {
                if *ctx.cancel.borrow() {
                    return cleanup.fail(Status::cancelled("machine startup cancelled")).await;
                }
                // Creation can commit even if the caller disappears. Keep
                // ownership of the reply until the minted ID has an owner.
                let creator = ctx.cladefs.clone();
                let tenant = root_cell.tenant;
                let mut creating = Box::pin(async move {
                    creator.create_ephemeral_memory_cell(tenant, memory_bytes).await
                });
                let mem_cell = match or_cancelled(&mut ctx.cancel, &mut creating).await {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        return cleanup
                            .fail(errno_status("creating ephemeral memory cell", e))
                            .await;
                    }
                    Err(cancelled) => {
                        let backend = ctx.cladefs.clone();
                        tokio::spawn(async move {
                            match creating.await {
                                Ok(cell) => {
                                    AutoMemCell::delete_on_start_failure(
                                        ctx.memory_work,
                                        backend,
                                        cell,
                                    )
                                    .await
                                }
                                Err(err) => log::debug!("cancelled memory allocation: {err:?}"),
                            }
                        });
                        return cleanup.fail(cancelled).await;
                    }
                };
                let mem_sock = cleanup.jail.host_mem_sock();
                let served = match or_cancelled(
                    &mut ctx.cancel,
                    ctx.cladefs.serve_memory(mem_cell, &mem_sock, vm_uid, vm_gid),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        AutoMemCell::delete_on_start_failure(
                            ctx.memory_work,
                            ctx.cladefs.clone(),
                            mem_cell,
                        )
                        .await;
                        return cleanup
                            .fail(errno_status("serving ephemeral memory cell", e))
                            .await;
                    }
                    Err(cancelled) => {
                        AutoMemCell::delete_on_start_failure(
                            ctx.memory_work,
                            ctx.cladefs.clone(),
                            mem_cell,
                        )
                        .await;
                        return cleanup.fail(cancelled).await;
                    }
                };
                cleanup.auto_mem = Some(AutoMemCell {
                    memory_work: ctx.memory_work.clone(),
                    cladefs: ctx.cladefs.clone(),
                    cell: mem_cell,
                    served,
                });
            }
        }
        let (mut cleanup, mut child) = cleanup.launch(&ctx, plan.network, "", console).await?;
        let pid = child.as_ref().id();
        let tap_info = cleanup
            .network
            .as_ref()
            .map(|net| (net.tap_name().to_owned(), net.guest_mac().to_owned()));

        let setup_fut = async {
            let api = wait_for_socket(&api_sock, child.as_mut(), SOCKET_WAIT).await?;

            let mut machine_cfg = json!({
                "vcpu_count": plan.vcpus,
                "mem_size_mib": mem_mib,
                "smt": false,
                "track_dirty_pages": false,
            });
            if let FirecrackerCpuConfig::Static(static_name) = fc_cpu_config {
                machine_cfg["cpu_template"] = json!(static_name);
            }
            initial_put(api, "/machine-config", &machine_cfg, API_TIMEOUT).await?;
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
            return cleanup.fail(err).await;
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
            kvm,
            attached_extras,
            has_network,
            caller_memory_backend,
            child.into_inner(),
            cleanup,
        ))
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
        kvm: kvm_mmu::Exposure,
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
            kvm,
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
        // Interrupt, lifecycle turn, drain and drop can all request the same stop.
        if self.stop_requested.swap(true, Ordering::AcqRel) {
            return;
        }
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
            loop {
                let mut guard = child_slot.lock().await;
                let Some(child) = guard.as_mut() else { return };
                match child.kill() {
                    Ok(()) => break,
                    Err(err) => log::warn!("machined: killing Firecracker {}: {err}", child.id()),
                }
                // The single escalation owns retries on transient signal errors.
                drop(guard);
                tokio::time::sleep(STOP_GRACE).await;
            }
            tokio::time::sleep(STOP_GRACE).await;
            // Pin the task directory under the same lock as try_wait, then
            // release it before reading anything that could stall in procfs.
            let tasks = {
                let guard = child_slot.lock().await;
                let Some(child) = guard.as_ref() else { return };
                let pid = child.id();
                log::warn!("machined: Firecracker {pid} still unreaped after SIGKILL");
                (pid, std::fs::File::open(format!("/proc/{pid}/task")))
            };
            tokio::task::spawn_blocking(move || {
                let (pid, tasks) = tasks;
                if let Err(err) = tasks.and_then(|dir| log_pending_threads(pid, &dir)) {
                    log::warn!("machined: inspecting Firecracker {pid} threads: {err}");
                }
            });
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
        // Missing exit status is handled as a lost worker below.
        let how = ended.wait_for(Option::is_some).await.ok().and_then(|h| h.clone());
        how.unwrap_or_else(|| Ended::Failed("firecracker waiter ended unexpectedly".into()))
    }
}

/// A zombie leader can still have a sibling in the kernel. Read only
/// scheduling diagnostics, never maps or syscall arguments. No observation
/// here substitutes for reaping the child.
fn log_pending_threads(pid: u32, tasks: &std::fs::File) -> std::io::Result<()> {
    let root = format!("/proc/self/fd/{}", tasks.as_raw_fd());
    for task in std::fs::read_dir(root)?.take(64) {
        let task = task?;
        let tid = task.file_name();
        let read = |name| std::fs::read_to_string(task.path().join(name));
        let state = read("stat")
            .map(|stat| stat.rsplit_once(") ").and_then(|(_, tail)| tail.chars().next()));
        let name = read("comm");
        let wchan = read("wchan");
        log::warn!(
            "machined: Firecracker {pid} tid={tid:?} name={name:?} state={state:?} wchan={wchan:?}"
        );
    }
    Ok(())
}

impl Drop for Vm {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod spawn_tests {
    use super::SOCKET_WAIT;
    use super::fc_process::{ChildKillOnDrop, initial_put, take_spawned, wait_for_socket};
    use serde_json::json;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::sync::{oneshot, watch};
    use tonic::Code;

    #[tokio::test]
    async fn api_socket_waits_for_listen_and_observes_child_exit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api");
        let socket = tokio::net::UnixSocket::new_stream().unwrap();
        let mut child =
            ChildKillOnDrop::new(std::process::Command::new("sleep").arg("30").spawn().unwrap());
        let _listening = {
            let ready = wait_for_socket(&path, child.as_mut(), SOCKET_WAIT);
            tokio::pin!(ready);
            assert!(futures::poll!(&mut ready).is_pending());
            socket.bind(&path).unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut ready).await.is_err());
            let listener = socket.listen(1).unwrap();
            let api = ready.await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            // A rejected snapshot must reach the caller on the original connection.
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            peer.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\n\r\ninvalid")
                .await
                .unwrap();
            let err = initial_put(api, "/snapshot/load", &json!({}), Duration::from_secs(2))
                .await
                .unwrap_err();
            let mut request = String::new();
            peer.read_to_string(&mut request).await.unwrap();
            assert!(request.starts_with("PUT /snapshot/load HTTP/1.1\r\n"));
            assert!(request.ends_with("\r\n\r\n{}"));
            assert_eq!(err.code(), Code::InvalidArgument);
            assert!(err.message().contains("invalid"));
            listener
        };
        child.as_mut().kill().unwrap();
        child.as_mut().wait().unwrap();
        let err = wait_for_socket(&path, child.as_mut(), SOCKET_WAIT).await.unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert!(err.message().contains("exited"));
    }

    #[tokio::test]
    async fn api_socket_bounds_refusal_and_preserves_other_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api");
        let socket = tokio::net::UnixSocket::new_stream().unwrap();
        socket.bind(&path).unwrap();
        let mut child =
            ChildKillOnDrop::new(std::process::Command::new("sleep").arg("30").spawn().unwrap());
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_socket(&path, child.as_mut(), Duration::from_millis(50)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.code(), Code::DeadlineExceeded);
        let bad = dir.path().join("loop");
        symlink(&bad, &bad).unwrap();
        let err =
            wait_for_socket(&bad, child.as_mut(), Duration::from_millis(100)).await.unwrap_err();
        assert!(
            err.message().contains(&std::io::Error::from_raw_os_error(libc::ELOOP).to_string())
        );
        child.kill_and_wait().await;
    }

    #[tokio::test]
    async fn cancellation_during_spawn_waits_for_child_reaping() {
        let (cancel, cancelled) = watch::channel(false);
        let (reply, spawned) = oneshot::channel();
        let receiving = take_spawned("test", &cancelled, spawned);
        tokio::pin!(receiving);
        assert!(futures::poll!(&mut receiving).is_pending());
        cancel.send_replace(true);
        assert!(futures::poll!(&mut receiving).is_pending());
        let child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let process = PathBuf::from(format!("/proc/{}", child.id()));
        assert!(reply.send(Ok(ChildKillOnDrop::new(child))).is_ok());
        assert!(matches!(receiving.await, Err(e) if e.code() == Code::Cancelled));
        assert!(!process.try_exists().unwrap(), "cancelled child is still live or unreaped");
    }
}
