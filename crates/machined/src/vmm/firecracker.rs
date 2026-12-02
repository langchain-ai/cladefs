// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux Firecracker VMM backend for `machined`.
//!
//! Spawns `firecracker --api-sock <sock> --enable-pci` directly (zero wrapper helper process per
//! VM), places the Firecracker child in its own cgroup v2 leaf so `machined`'s embedded `cladefsd`
//! TMO+zram governor automatically reclaims cold pages, configures `F_DISK` XFS-DAX (`cladefs` +
//! backend-served `pmem` + `Mappings` memory backend), optional `virtio-balloon`
//! (`free_page_reporting: true`, `deflate_on_oom: true`), and optional TAP + `machine_net`
//! userspace egress-policy networking.

use std::io::Write;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use libcladefs::CellId;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;
use tokio::sync::{Mutex, watch};
use tonic::Status;

use crate::checks::{self, CLADEFS_STREAM_PORT, DAX_ALIGN, ROOT_TAG};
use crate::proto;
use crate::vmm::cgroup::VmCgroup;
use crate::vmm::fc_http;
use crate::vmm::net_linux::LinuxNetwork;
use crate::vmm::{Ended, RestoreSpec, SnapshotCmd, SnapshotReply, StartContext};

/// Default timeout for Firecracker control-plane HTTP calls (config, pause, resume).
const API_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for Firecracker snapshot create/load calls (may persist or load guest memory).
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum time to wait for Firecracker to bind its Unix API socket after spawn.
const API_SOCK_WAIT: Duration = Duration::from_secs(10);

/// Firecracker exit codes defined by cladefs's Firecracker build.
const EXIT_CLADEFSD_LOST: i32 = 158;
const EXIT_DAX_FAULT: i32 = 159;

static NEXT_FC_ID: AtomicU64 = AtomicU64::new(1);

/// Resolves the default `firecracker` binary on Linux:
/// 1. `firecracker` beside `machined`,
/// 2. `firecracker` on `PATH`,
/// 3. `/usr/local/bin/firecracker`.
pub(crate) fn default_helper() -> std::io::Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("firecracker");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("firecracker");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Ok(PathBuf::from("/usr/local/bin/firecracker"))
}

/// Computes the host Linux KVM CPU fingerprint (`sha256("kvm-<arch>:<model>")`).
fn host_cpu_fingerprint() -> String {
    let arch = std::env::consts::ARCH;
    let model = read_cpu_model().unwrap_or_else(|| "unknown".into());
    let mut h = Sha256::new();
    h.update(format!("kvm-{arch}:{model}").as_bytes());
    let digest = h.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn read_cpu_model() -> Option<String> {
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                if k == "model name" || k == "CPU part" {
                    let v = v.trim();
                    if !v.is_empty() {
                        return Some(v.to_owned());
                    }
                }
            }
        }
    }
    std::fs::read_to_string("/sys/devices/system/cpu/cpu0/regs/identification/midr_el1")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Resources tied to one Firecracker VM process, dropped once the child has exited.
struct VmResources {
    api_sock: PathBuf,
    fc_log: PathBuf,
    vsock_socket: PathBuf,
    mem_sock: Option<PathBuf>,
    auto_mem_cell: Option<CellId>,
    cladefs: libcladefs::Daemon,
    _network: Option<LinuxNetwork>,
    _cgroup: Option<VmCgroup>,
}

impl VmResources {
    async fn cleanup(mut self) {
        // Drop network & cgroup after child exit so the kernel can remove the empty leaf and TAP.
        drop(self._network.take());
        drop(self._cgroup.take());
        let _ = std::fs::remove_file(&self.api_sock);
        let _ = std::fs::remove_file(&self.fc_log);
        let _ = std::fs::remove_file(&self.vsock_socket);
        let stream_sock =
            PathBuf::from(format!("{}_{}", self.vsock_socket.display(), CLADEFS_STREAM_PORT));
        let _ = std::fs::remove_file(&stream_sock);
        if let Some(mem_sock) = &self.mem_sock {
            let _ = std::fs::remove_file(mem_sock);
        }
        if let Some(cell) = self.auto_mem_cell.take() {
            // Briefly retry on EBUSY while cladefsd finishes closing the disconnected memory
            // backend session.
            for attempt in 0..20 {
                match self.cladefs.delete_cell(cell).await {
                    Ok(()) => break,
                    Err(err) => {
                        if attempt == 19 {
                            log::warn!("machined: deleting auto memory cell {cell}: {err:#}");
                        } else {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    }
}

/// A running (or suspended) Firecracker VM on Linux. Dropping it stops and reaps Firecracker.
pub(crate) struct Vm {
    pid: u32,
    api_sock: PathBuf,
    vsock_socket: PathBuf,
    cpu_fingerprint: String,
    /// True if the caller explicitly passed `memory_backend_socket` (so `SnapshotMachine` with
    /// empty `memory_path` persists into the caller's memory cell).
    caller_memory_backend: bool,
    released: AtomicBool,
    stop_requested: Arc<AtomicBool>,
    child_kill: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    ended: watch::Receiver<Option<Ended>>,
}

impl Vm {
    /// Spawns Firecracker, configures it for `spec`, and starts the VM (`InstanceStart`).
    pub(crate) async fn start(
        ctx: StartContext,
        spec: proto::MachineSpec,
        console: impl Write + Send + 'static,
    ) -> Result<Self, Status> {
        let plan = checks::plan(&ctx.images, &spec)?;
        let cell_cap =
            ctx.cladefs.cell_capacity(plan.root).await.map_err(|e| {
                Status::failed_precondition(format!("root cell {}: {e:#}", plan.root))
            })?;
        if cell_cap == 0 {
            return Err(Status::failed_precondition(format!(
                "root cell {} has zero capacity",
                plan.root
            )));
        }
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
            None => cell_cap.next_multiple_of(DAX_ALIGN).max(DAX_ALIGN),
        };
        let pmem_size_mib = dax_bytes >> 20;

        let fc_dir = ctx.state.join("fc");
        std::fs::create_dir_all(&fc_dir)
            .map_err(|e| Status::internal(format!("creating {}: {e}", fc_dir.display())))?;
        let seq = NEXT_FC_ID.fetch_add(1, Ordering::Relaxed);
        let api_sock = fc_dir.join(format!("{seq}.api.sock"));
        let fc_log = fc_dir.join(format!("{seq}.log"));

        // Ensure a `Mappings` memory backend exists (required by Firecracker's backend-served
        // pmem DAX window). If the caller didn't supply one, auto-create an ephemeral memory cell
        // in machined's embedded cladefsd and delete it when this VM exits.
        let caller_memory_backend = plan.memory_backend_socket.is_some();
        let (mem_backend_path, auto_mem_cell, auto_mem_sock) = match plan.memory_backend_socket {
            Some(sock) => (sock, None, None),
            None => {
                let mem_bytes = u64::from(plan.mem_size_mib) << 20;
                // Default tenant 0 is always open without requiring Grant().
                let mem_cell =
                    ctx.cladefs.create_ephemeral_memory_cell(0, mem_bytes).await.map_err(|e| {
                        Status::resource_exhausted(format!("creating ephemeral memory cell: {e:#}"))
                    })?;
                let mem_sock = fc_dir.join(format!("{seq}.mem.sock"));
                let _ = std::fs::remove_file(&mem_sock);
                if let Err(e) = ctx.cladefs.serve_memory(mem_cell, &mem_sock).await {
                    let _ = ctx.cladefs.delete_cell(mem_cell).await;
                    return Err(Status::internal(format!("serving ephemeral memory cell: {e:#}")));
                }
                (mem_sock.clone(), Some(mem_cell), Some(mem_sock))
            }
        };

        let network = match plan.network {
            Some(net_cfg) => Some(LinuxNetwork::start(net_cfg).map_err(|e| {
                Status::internal(format!("setting up Linux TAP network for {}: {e}", ctx.name))
            })?),
            None => None,
        };

        let spawned = spawn_firecracker(&ctx.helper, &ctx.name, &api_sock, &fc_log, console).await;
        let (mut child, stderr_buf, console_task) = match spawned {
            Ok(s) => s,
            Err(status) => {
                drop(network);
                cleanup_early(
                    &ctx.cladefs,
                    auto_mem_cell,
                    auto_mem_sock.as_deref(),
                    &api_sock,
                    &fc_log,
                )
                .await;
                return Err(status);
            }
        };
        let pid = child.id().unwrap_or(0);
        let cgroup = match VmCgroup::attach(ctx.cgroup_base.as_deref(), &ctx.name, pid) {
            Ok(cg) => cg,
            Err(msg) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                console_task.abort();
                drop(network);
                cleanup_early(
                    &ctx.cladefs,
                    auto_mem_cell,
                    auto_mem_sock.as_deref(),
                    &api_sock,
                    &fc_log,
                )
                .await;
                return Err(Status::failed_precondition(msg));
            }
        };

        // Configure Firecracker devices over its Unix API socket.
        let configured = async {
            fc_http::request(
                &api_sock,
                "PUT",
                "/machine-config",
                Some(&json!({
                    "vcpu_count": plan.vcpus,
                    "mem_size_mib": plan.mem_size_mib,
                })),
                API_TIMEOUT,
            )
            .await?;

            let mut boot_body = json!({
                "kernel_image_path": plan.kernel.to_string_lossy(),
                "boot_args": plan.boot_args,
            });
            if let Some(initrd) = &plan.initrd {
                boot_body["initrd_path"] = json!(initrd.to_string_lossy());
            }
            fc_http::request(&api_sock, "PUT", "/boot-source", Some(&boot_body), API_TIMEOUT)
                .await?;

            fc_http::request(
                &api_sock,
                "PUT",
                "/vsock",
                Some(&json!({
                    "guest_cid": 3,
                    "uds_path": ctx.vsock_socket.to_string_lossy(),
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
                    "backend_path": mem_backend_path.to_string_lossy(),
                })),
                API_TIMEOUT,
            )
            .await?;

            let stream_listener = format!("{}_{}", ctx.vsock_socket.display(), CLADEFS_STREAM_PORT);
            fc_http::request(
                &api_sock,
                "PUT",
                &format!("/cladefs/{ROOT_TAG}"),
                Some(&json!({
                    "id": ROOT_TAG,
                    "tag": ROOT_TAG,
                    "path_on_host": plan.root.to_string(),
                    "capacity": cell_cap,
                    "cladefsd_socket": ctx.cladefs_socket.to_string_lossy(),
                    "disk": true,
                    "stream": {
                        "port": CLADEFS_STREAM_PORT,
                        "listener": stream_listener,
                    },
                })),
                API_TIMEOUT,
            )
            .await?;

            fc_http::request(
                &api_sock,
                "PUT",
                &format!("/pmem/{ROOT_TAG}"),
                Some(&json!({
                    "id": ROOT_TAG,
                    "size_mib": pmem_size_mib,
                })),
                API_TIMEOUT,
            )
            .await?;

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

            if let Some(net) = &network {
                fc_http::request(
                    &api_sock,
                    "PUT",
                    "/network-interfaces/eth0",
                    Some(&json!({
                        "iface_id": "eth0",
                        "guest_mac": net.guest_mac(),
                        "host_dev_name": net.tap_name(),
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
        }
        .await;

        if let Err(err) = configured {
            let _ = child.kill().await;
            let _ = child.wait().await;
            console_task.abort();
            let resources = VmResources {
                api_sock,
                fc_log,
                vsock_socket: ctx.vsock_socket,
                mem_sock: auto_mem_sock,
                auto_mem_cell,
                cladefs: ctx.cladefs,
                _network: network,
                _cgroup: cgroup,
            };
            resources.cleanup().await;
            let tail = stderr_buf.lock().await.clone();
            let msg = if tail.is_empty() {
                err.message().to_owned()
            } else {
                format!("{} (stderr: {})", err.message(), tail.trim())
            };
            return Err(Status::new(err.code(), msg));
        }

        let resources = VmResources {
            api_sock: api_sock.clone(),
            fc_log,
            vsock_socket: ctx.vsock_socket.clone(),
            mem_sock: auto_mem_sock,
            auto_mem_cell,
            cladefs: ctx.cladefs,
            _network: network,
            _cgroup: cgroup,
        };
        Ok(Self::finish_spawn(
            pid,
            api_sock,
            ctx.vsock_socket,
            caller_memory_backend,
            child,
            console_task,
            resources,
        ))
    }

    /// Spawns Firecracker and restores a VM from a snapshot (`PUT /snapshot/load`).
    pub(crate) async fn restore(
        ctx: StartContext,
        restore: RestoreSpec,
        console: impl Write + Send + 'static,
    ) -> Result<(Self, proto::MachineSpec), Status> {
        let snapshot_path = checks::host_path("snapshot_path", &restore.snapshot_path)?;
        let memory_path = checks::optional_host_path("memory_path", &restore.memory_path)?;
        let backend_sock =
            checks::optional_host_path("memory_backend_socket", &restore.memory_backend_socket)?;
        let (mem_backend_json, caller_memory_backend) = match (&memory_path, &backend_sock) {
            (Some(mem), None) => (
                json!({
                    "backend_type": "File",
                    "backend_path": mem.to_string_lossy(),
                }),
                false,
            ),
            (None, Some(sock)) => (
                json!({
                    "backend_type": "Mappings",
                    "backend_path": sock.to_string_lossy(),
                }),
                true,
            ),
            _ => {
                return Err(Status::invalid_argument(
                    "RestoreMachine requires exactly one of memory_path or memory_backend_socket",
                ));
            }
        };

        let network = match &restore.network {
            Some(net_proto) => {
                let net_cfg = checks::network(net_proto)?;
                Some(LinuxNetwork::start(net_cfg).map_err(|e| {
                    Status::internal(format!("setting up Linux TAP network for {}: {e}", ctx.name))
                })?)
            }
            None => None,
        };

        let fc_dir = ctx.state.join("fc");
        std::fs::create_dir_all(&fc_dir)
            .map_err(|e| Status::internal(format!("creating {}: {e}", fc_dir.display())))?;
        let seq = NEXT_FC_ID.fetch_add(1, Ordering::Relaxed);
        let api_sock = fc_dir.join(format!("{seq}.api.sock"));
        let fc_log = fc_dir.join(format!("{seq}.log"));

        let spawned = spawn_firecracker(&ctx.helper, &ctx.name, &api_sock, &fc_log, console).await;
        let (mut child, stderr_buf, console_task) = match spawned {
            Ok(s) => s,
            Err(status) => {
                drop(network);
                cleanup_early(&ctx.cladefs, None, None, &api_sock, &fc_log).await;
                return Err(status);
            }
        };
        let pid = child.id().unwrap_or(0);
        let cgroup = match VmCgroup::attach(ctx.cgroup_base.as_deref(), &ctx.name, pid) {
            Ok(cg) => cg,
            Err(msg) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                console_task.abort();
                drop(network);
                cleanup_early(&ctx.cladefs, None, None, &api_sock, &fc_log).await;
                return Err(Status::failed_precondition(msg));
            }
        };

        let loaded = async {
            let stream_listener = format!("{}_{}", ctx.vsock_socket.display(), CLADEFS_STREAM_PORT);
            let mut cladefs_override = json!({
                "id": ROOT_TAG,
                "cladefsd_socket": ctx.cladefs_socket.to_string_lossy(),
                "stream": {
                    "port": CLADEFS_STREAM_PORT,
                    "listener": stream_listener,
                },
            });
            if let Some(root) = &restore.root {
                let id = CellId { tenant: root.tenant, id: root.cell };
                cladefs_override["path_on_host"] = json!(id.to_string());
            }
            let network_overrides = match &network {
                Some(net) => json!([{
                    "iface_id": "eth0",
                    "host_dev_name": net.tap_name(),
                }]),
                None => json!([]),
            };
            let mut body = json!({
                "snapshot_path": snapshot_path.to_string_lossy(),
                "mem_backend": mem_backend_json,
                "resume_vm": restore.resume,
                "vsock_override": {
                    "uds_path": ctx.vsock_socket.to_string_lossy(),
                },
                "network_overrides": network_overrides,
                "cladefs_overrides": [cladefs_override],
            });
            if cfg!(target_arch = "x86_64") {
                body["clock_realtime"] = json!(true);
            }
            fc_http::request(&api_sock, "PUT", "/snapshot/load", Some(&body), SNAPSHOT_TIMEOUT)
                .await?;

            // Reconstruct the MachineSpec from Firecracker's live VM config.
            let vm_cfg = fc_http::request::<()>(&api_sock, "GET", "/vm/config", None, API_TIMEOUT)
                .await
                .ok()
                .flatten();
            let vcpus = vm_cfg
                .as_ref()
                .and_then(|c| c.pointer("/machine-config/vcpu_count"))
                .and_then(Value::as_u64)
                .unwrap_or(1) as u32;
            let mem_mib = vm_cfg
                .as_ref()
                .and_then(|c| c.pointer("/machine-config/mem_size_mib"))
                .and_then(Value::as_u64)
                .unwrap_or(256);
            let balloon =
                vm_cfg.as_ref().and_then(|c| c.get("balloon")).is_some_and(|v| !v.is_null());
            let pmem_bytes = vm_cfg
                .as_ref()
                .and_then(|c| c.get("pmem"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|p| p.get("size_mib"))
                .and_then(Value::as_u64)
                .map_or(0, |mib| mib << 20);

            Ok::<proto::MachineSpec, Status>(proto::MachineSpec {
                vcpus,
                memory_bytes: mem_mib << 20,
                boot: None,
                network: restore.network.clone(),
                root: restore.root,
                vsock_listen_ports: restore.vsock_listen_ports.clone(),
                labels: Default::default(),
                root_dax_window_bytes: pmem_bytes,
                balloon,
                nested_virtualization: false,
                memory_backend_socket: restore.memory_backend_socket.clone(),
            })
        }
        .await;

        let restored_spec = match loaded {
            Ok(spec) => spec,
            Err(err) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                console_task.abort();
                let resources = VmResources {
                    api_sock,
                    fc_log,
                    vsock_socket: ctx.vsock_socket,
                    mem_sock: None,
                    auto_mem_cell: None,
                    cladefs: ctx.cladefs,
                    _network: network,
                    _cgroup: cgroup,
                };
                resources.cleanup().await;
                let tail = stderr_buf.lock().await.clone();
                let msg = if tail.is_empty() {
                    err.message().to_owned()
                } else {
                    format!("{} (stderr: {})", err.message(), tail.trim())
                };
                return Err(Status::new(err.code(), msg));
            }
        };

        let resources = VmResources {
            api_sock: api_sock.clone(),
            fc_log,
            vsock_socket: ctx.vsock_socket.clone(),
            mem_sock: None,
            auto_mem_cell: None,
            cladefs: ctx.cladefs,
            _network: network,
            _cgroup: cgroup,
        };
        let vm = Self::finish_spawn(
            pid,
            api_sock,
            ctx.vsock_socket,
            caller_memory_backend,
            child,
            console_task,
            resources,
        );
        Ok((vm, restored_spec))
    }

    fn finish_spawn(
        pid: u32,
        api_sock: PathBuf,
        vsock_socket: PathBuf,
        caller_memory_backend: bool,
        mut child: tokio::process::Child,
        console_task: tokio::task::JoinHandle<()>,
        resources: VmResources,
    ) -> Self {
        let stop_requested = Arc::new(AtomicBool::new(false));
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
        let (ended_tx, ended) = watch::channel(None);
        let stop_flag = stop_requested.clone();
        tokio::spawn(async move {
            let status = tokio::select! {
                res = child.wait() => res,
                _ = kill_rx => {
                    // Graceful SIGTERM first, then SIGKILL if Firecracker doesn't exit quickly.
                    if let Some(pid) = child.id() {
                        // SAFETY: sending SIGTERM to our own child PID.
                        let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                    }
                    match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
                        Ok(res) => res,
                        Err(_) => {
                            let _ = child.kill().await;
                            child.wait().await
                        }
                    }
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(2), console_task).await;
            resources.cleanup().await;
            let how = classify_exit(status, stop_flag.load(Ordering::SeqCst));
            ended_tx.send_replace(Some(how));
        });
        Self {
            pid,
            api_sock,
            vsock_socket,
            cpu_fingerprint: host_cpu_fingerprint(),
            caller_memory_backend,
            released: AtomicBool::new(false),
            stop_requested,
            child_kill: Arc::new(Mutex::new(Some(kill_tx))),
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

    pub(crate) fn stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        let kill = self.child_kill.clone();
        tokio::spawn(async move {
            if let Some(tx) = kill.lock().await.take() {
                let _ = tx.send(());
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
        .await
        .map(|_| ())
    }

    pub(crate) async fn resume(&self) -> Result<(), Status> {
        if self.released.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition(
                "machine cells are released: call ReopenMachineCells before ResumeMachine",
            ));
        }
        fc_http::request(
            &self.api_sock,
            "PATCH",
            "/vm",
            Some(&json!({ "state": "Resumed" })),
            API_TIMEOUT,
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn snapshot(&self, cmd: SnapshotCmd) -> Result<SnapshotReply, Status> {
        let snapshot_path = checks::host_path("snapshot_path", &cmd.snapshot_path)?;
        let memory_path = checks::optional_host_path("memory_path", &cmd.memory_path)?;
        match (&memory_path, self.caller_memory_backend) {
            (Some(_), true) => {
                return Err(Status::invalid_argument(
                    "machine uses memory_backend_socket; omit memory_path to persist into the \
                     memory cell",
                ));
            }
            (None, false) => {
                return Err(Status::invalid_argument(
                    "machine has no memory_backend_socket; set memory_path for a split snapshot",
                ));
            }
            _ => {}
        }
        let mut body = json!({
            "snapshot_type": "Full",
            "snapshot_path": snapshot_path.to_string_lossy(),
            "for_migration": cmd.for_migration,
        });
        if let Some(mem) = &memory_path {
            body["mem_file_path"] = json!(mem.to_string_lossy());
        }
        let resp = fc_http::request(
            &self.api_sock,
            "PUT",
            "/snapshot/create",
            Some(&body),
            SNAPSHOT_TIMEOUT,
        )
        .await?;
        let (mut memory_tenant, mut memory_cell, mut memory_version, mut memory_ephemeral) =
            (0, 0, 0, false);
        if let Some(val) = resp {
            if let Some(err) = val.get("error").and_then(Value::as_str) {
                return Err(Status::internal(format!("cladefsd memory persist failed: {err}")));
            }
            memory_tenant = val.get("tenant").and_then(Value::as_u64).unwrap_or(0);
            memory_cell = val.get("cell").and_then(Value::as_u64).unwrap_or(0);
            memory_version = val.get("version").and_then(Value::as_u64).unwrap_or(0);
            memory_ephemeral = val.get("ephemeral").and_then(Value::as_bool).unwrap_or(false);
        }
        Ok(SnapshotReply {
            memory_tenant,
            memory_cell,
            memory_version,
            memory_ephemeral,
            cpu_fingerprint: self.cpu_fingerprint.clone(),
        })
    }

    pub(crate) async fn release_cells(&self) -> Result<(), Status> {
        fc_http::request(
            &self.api_sock,
            "PATCH",
            &format!("/cladefs/{ROOT_TAG}"),
            Some(&json!({ "state": "Released" })),
            API_TIMEOUT,
        )
        .await?;
        self.released.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) async fn reopen_cells(&self) -> Result<(), Status> {
        fc_http::request(
            &self.api_sock,
            "PATCH",
            &format!("/cladefs/{ROOT_TAG}"),
            Some(&json!({ "state": "Open" })),
            API_TIMEOUT,
        )
        .await?;
        self.released.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) async fn wait(&self) -> Ended {
        let mut ended = self.ended.clone();
        let how = ended.wait_for(Option::is_some).await.ok().and_then(|h| h.clone());
        how.unwrap_or_else(|| Ended::Failed("firecracker monitor ended unexpectedly".into()))
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn spawn_firecracker(
    binary: &Path,
    name: &str,
    api_sock: &Path,
    fc_log: &Path,
    mut console: impl Write + Send + 'static,
) -> Result<(tokio::process::Child, Arc<Mutex<String>>, tokio::task::JoinHandle<()>), Status> {
    let _ = std::fs::remove_file(api_sock);
    let _ = std::fs::File::create(fc_log);
    let mut child = tokio::process::Command::new(binary)
        .args([
            "--id",
            name,
            "--api-sock",
            &api_sock.to_string_lossy(),
            "--enable-pci",
            "--log-path",
            &fc_log.to_string_lossy(),
            "--level",
            "Warning",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Status::internal(format!("starting Firecracker {}: {e}", binary.display())))?;

    let mut stdout = child.stdout.take().ok_or_else(|| Status::internal("Firecracker stdout"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| Status::internal("Firecracker stderr"))?;
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let stderr_cap = stderr_buf.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut guard = stderr_cap.lock().await;
                    if guard.len() < 8192 {
                        guard.push_str(&String::from_utf8_lossy(&buf[..n]));
                    }
                }
            }
        }
    });
    let console_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = console.write_all(&buf[..n]);
                }
            }
        }
    });

    // Wait for Firecracker to create its API Unix socket.
    let deadline = Instant::now() + API_SOCK_WAIT;
    loop {
        if api_sock.exists() {
            return Ok((child, stderr_buf, console_task));
        }
        if let Ok(Some(status)) = child.try_wait() {
            console_task.abort();
            let err_text = stderr_buf.lock().await.clone();
            return Err(Status::failed_precondition(format!(
                "Firecracker exited before binding API socket ({status}): {}",
                err_text.trim()
            )));
        }
        if Instant::now() >= deadline {
            let _ = child.kill().await;
            let _ = child.wait().await;
            console_task.abort();
            return Err(Status::deadline_exceeded(format!(
                "Firecracker did not bind API socket {} within {}s",
                api_sock.display(),
                API_SOCK_WAIT.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn cleanup_early(
    cladefs: &libcladefs::Daemon,
    auto_mem_cell: Option<CellId>,
    mem_sock: Option<&Path>,
    api_sock: &Path,
    fc_log: &Path,
) {
    let _ = std::fs::remove_file(api_sock);
    let _ = std::fs::remove_file(fc_log);
    if let Some(sock) = mem_sock {
        let _ = std::fs::remove_file(sock);
    }
    if let Some(cell) = auto_mem_cell {
        let _ = cladefs.delete_cell(cell).await;
    }
}

fn classify_exit(status: std::io::Result<std::process::ExitStatus>, stop_requested: bool) -> Ended {
    if stop_requested {
        return Ended::Stopped;
    }
    match status {
        Ok(st) if st.success() => Ended::Poweroff,
        Ok(st) => match st.code() {
            Some(EXIT_CLADEFSD_LOST) => {
                Ended::Failed("Firecracker lost connection to cladefsd (exit 158)".into())
            }
            Some(EXIT_DAX_FAULT) => {
                Ended::Failed("Firecracker cladefs DAX fault (exit 159)".into())
            }
            Some(code) => Ended::Failed(format!("Firecracker exited with code {code}")),
            None => match st.signal() {
                Some(sig) => Ended::Failed(format!("Firecracker killed by signal {sig}")),
                None => Ended::Failed(format!("Firecracker ended ({st})")),
            },
        },
        Err(e) => Ended::Failed(format!("waiting for Firecracker failed: {e}")),
    }
}
