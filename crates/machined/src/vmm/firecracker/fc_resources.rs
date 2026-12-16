// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-VM jail, sockets, memory cell, network and cgroup lifetimes.

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::sync::watch;
use tonic::Status;

use super::fc_process::{ChildKillOnDrop, spawn_console_pump, spawn_firecracker};
use super::{AttachedExtraDisk, NEXT_VM_SEQ, or_cancelled};
use crate::vmm::cgroup::VmCgroup;
use crate::vmm::jail::{self, CallerSocketGrant, VmJail};
use crate::vmm::net_linux::LinuxNetwork;
use crate::vmm::{StartContext, cell_grants, errno_status};

/// Owned auto-created ephemeral `Kind::Memory` cell and its `ServeMemory` listener handle.
pub(super) struct AutoMemCell {
    pub(super) memory_work: watch::Receiver<()>,
    pub(super) cladefs: crate::cladefs::CladefsBackend,
    pub(super) cell: libcladefs::CellId,
    pub(super) served: crate::cladefs::ServedMemoryHandle,
}

impl AutoMemCell {
    /// Deletes the ephemeral memory cell, briefly retrying `EBUSY` in external-daemon mode while
    /// the external `ServeMemory` thread drops its open cell reference after Firecracker exits.
    async fn delete_with_retry(
        cladefs: &crate::cladefs::CladefsBackend,
        cell: libcladefs::CellId,
        attempts: usize,
        interval: Duration,
    ) -> Result<(), libcladefs::Errno> {
        for attempt in 0..attempts {
            match cladefs.delete_cell(cell).await {
                Ok(()) | Err(libcladefs::Errno::ENOENT) => return Ok(()),
                Err(libcladefs::Errno::EBUSY) if attempt + 1 < attempts => {
                    tokio::time::sleep(interval).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(libcladefs::Errno::EBUSY)
    }

    /// Deletes an ephemeral memory cell after startup fails or is cancelled.
    ///
    /// A listener on either backend can outlive the cancelled call. The cell may remain
    /// `EBUSY` if Firecracker never connected or if `Start` was cancelled/errored after the RPC
    /// reached the daemon. Retry briefly inline, then finish reaping asynchronously past
    /// the 15s deadline so neither the caller blocks for 15s nor the ephemeral memory cell leaks.
    pub(super) async fn delete_on_start_failure(
        memory_work: watch::Receiver<()>,
        cladefs: crate::cladefs::CladefsBackend,
        cell: libcladefs::CellId,
    ) {
        match Self::delete_with_retry(&cladefs, cell, 4, Duration::from_millis(50)).await {
            Ok(()) => {}
            Err(libcladefs::Errno::EBUSY) => {
                tokio::spawn(async move {
                    let _work = memory_work;
                    if let Err(err) =
                        Self::delete_with_retry(&cladefs, cell, 40, Duration::from_millis(500))
                            .await
                    {
                        log::warn!(
                            "machined: deferred delete of auto-ephemeral memory cell \
                             {cell}: {err:?}"
                        );
                    }
                });
            }
            Err(err) => {
                log::warn!("machined: deleting auto-ephemeral memory cell {cell}: {err:?}");
            }
        }
    }

    /// Cancels any still-pending `ServeMemory` listener via its owned atomic cancel flag, waits
    /// for its open cell reference to drop, and deletes the ephemeral memory cell on startup
    /// failure (leaving socket unlinking exclusively to the listener thread).
    async fn abort_and_delete(self) {
        let Self { memory_work, cladefs, cell, served } = self;
        if let crate::cladefs::ServedMemoryHandle::Embedded(mut served) = served {
            // `ServedMemory::abort_and_join` joins a short-lived listener thread and cannot panic.
            let _ = tokio::task::spawn_blocking(move || served.abort_and_join()).await;
        }
        Self::delete_on_start_failure(memory_work, cladefs, cell).await;
    }

    /// Waits for the `ServeMemory` serving thread to finish after Firecracker exits, then deletes
    /// the ephemeral memory cell.
    async fn join_and_delete(self) {
        let Self { cladefs, cell, served, memory_work: _work } = self;
        let (attempts, interval) = match served {
            crate::cladefs::ServedMemoryHandle::Embedded(mut served) => {
                // `ServedMemory::join` joins the serving thread after Firecracker exited.
                let _ = tokio::task::spawn_blocking(move || served.join()).await;
                (1, Duration::ZERO)
            }
            crate::cladefs::ServedMemoryHandle::External => (100, Duration::from_millis(50)),
        };
        if let Err(err) = Self::delete_with_retry(&cladefs, cell, attempts, interval).await {
            log::warn!("machined: deleting auto-ephemeral memory cell {cell}: {err:?}");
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

        // Cleanup only. The path may already be gone.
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

            // Cleanup only. The path may already be gone.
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
                // Cleanup only. The path may already be gone.
                let _ = std::fs::remove_file(&jail_sock);
                return Err(Status::internal(format!(
                    "chown jailed vsock port proxy {}: {err}",
                    jail_sock.display()
                )));
            }
            if let Err(e) =
                std::fs::set_permissions(&jail_sock, std::fs::Permissions::from_mode(0o600))
            {
                // Cleanup only. The path may already be gone.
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
                    // No credentials means the connection is refused.
                    let allowed = from_fc.peer_cred().ok().is_some_and(|cred| cred.uid() == vm_uid);
                    if !allowed {
                        continue;
                    }
                    let target = host_target.clone();
                    let mut conn_stop = stop_rx.clone();
                    tokio::spawn(async move {
                        let Ok(mut to_host) = UnixStream::connect(&target).await else {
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
        // The worker may already have stopped.
        let _ = self.stop.send(true);
        for task in &self.tasks {
            task.abort();
        }
        for sock in &self.port_sockets {
            // Cleanup only. The path may already be gone.
            let _ = std::fs::remove_file(sock);
        }
        // Cleanup only. The path may already be gone.
        let _ = std::fs::remove_file(&self.public_vsock);
    }
}

/// Bundles all per-VM resources cleaned up together once Firecracker exits (or if startup fails).
pub(super) struct VmCleanup {
    vsock_bridge: Option<VsockBridge>,
    cgroup: Option<VmCgroup>,
    pub(super) network: Option<LinuxNetwork>,
    vm_cladefs_guard: Option<crate::cladefs::VmSocketHandle>,
    pub(super) caller_mem_grant: Option<CallerSocketGrant>,
    pub(super) auto_mem: Option<AutoMemCell>,
    pub(super) jail: VmJail,
    seq: u64,
}

impl VmCleanup {
    pub(super) fn create(ctx: &StartContext, has_network: bool) -> Result<Self, Status> {
        jail::require_isolation_privileges()?;
        let seq = NEXT_VM_SEQ.fetch_add(1, Ordering::Relaxed);
        let fc_dir = ctx.state.join("fc");
        std::fs::create_dir_all(&fc_dir)
            .map_err(|e| Status::internal(format!("creating {}: {e}", fc_dir.display())))?;

        let uid_lease = ctx.uid_pool.allocate()?;
        let jail = VmJail::create(&fc_dir, seq, uid_lease, has_network)?;
        Ok(Self {
            seq,
            jail,
            vsock_bridge: None,
            cgroup: None,
            network: None,
            vm_cladefs_guard: None,
            caller_mem_grant: None,
            auto_mem: None,
        })
    }

    pub(super) async fn fail<T>(self, status: Status) -> Result<T, Status> {
        self.finish(true).await;
        Err(status)
    }

    /// Serve only the authorized cells and bridge the caller's vsock ports.
    pub(super) async fn serve<'a>(
        &mut self,
        ctx: &mut StartContext,
        root_cell: libcladefs::CellId,
        disks: impl ExactSizeIterator<Item = &'a AttachedExtraDisk>,
        ports: &[u32],
    ) -> Result<(), Status> {
        let (vm_uid, vm_gid) = (self.jail.uid(), self.jail.gid());
        let vm_cladefs_sock = self.jail.host_cladefs_sock();
        let private_vsock = self.jail.host_vsock_path();
        let grants = cell_grants(root_cell, disks.map(|disk| Ok((disk.cell, disk.read_only))))?;
        self.vm_cladefs_guard = Some(
            or_cancelled(
                &mut ctx.cancel,
                ctx.cladefs.serve_vm_cells(
                    grants,
                    &vm_cladefs_sock,
                    Some(vm_uid),
                    Some(vm_gid),
                    None,
                ),
            )
            .await?
            .map_err(|e| {
                errno_status(&format!("serving cell-scoped cladefs socket for {root_cell}"), e)
            })?,
        );
        self.vsock_bridge = Some(VsockBridge::create(
            ctx.vsock_socket.clone(),
            &private_vsock,
            ports,
            vm_uid,
            vm_gid,
        )?);
        Ok(())
    }

    /// Start the network before building the spawn plan, then attach the child to its cgroup
    /// before booting guest memory. Reap the child before unwinding resources on failure.
    pub(super) async fn launch(
        mut self,
        ctx: &StartContext,
        network: Option<machine_net::NetworkConfig>,
        operation: &str,
        console: impl Write + Send + 'static,
    ) -> Result<(Self, ChildKillOnDrop), Status> {
        let netns_fd = if let Some(cfg) = network {
            let net = match LinuxNetwork::start(cfg, self.jail.uid(), self.jail.gid()) {
                Ok(net) => net,
                Err(e) => {
                    return self
                        .fail(Status::internal(format!(
                            "setting up isolated Linux TAP network for {operation}{}: {e}",
                            ctx.name
                        )))
                        .await;
                }
            };
            let fd = net.netns_fd();
            self.network = Some(net);
            Some(fd)
        } else {
            None
        };
        let spawn_plan = match self.jail.build_spawn_plan() {
            Ok(plan) => plan,
            Err(e) => return self.fail(e).await,
        };
        let fc_id = format!("vm-{}", self.seq);
        let mut child = match spawn_firecracker(&fc_id, spawn_plan, netns_fd, &ctx.cancel).await {
            Ok(child) => child,
            Err(e) => return self.fail(e).await,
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
                return self.fail(Status::failed_precondition(msg)).await;
            }
        };
        self.cgroup = cgroup;

        // Wire stdout/stderr into the console ring buffer immediately so early boot errors appear.
        let stdout = child.as_mut().stdout.take().map(OwnedFd::from);
        let stderr = child.as_mut().stderr.take().map(OwnedFd::from);
        let console = Arc::new(std::sync::Mutex::new(console));
        spawn_console_pump(stdout, console.clone());
        spawn_console_pump(stderr, console);
        Ok((self, child))
    }

    pub(super) async fn finish(mut self, aborted_before_connect: bool) {
        // Drop network, vsock bridge, cell-scoped cladefs listener, and cgroup first.
        drop(self.network.take());
        drop(self.vsock_bridge.take());
        if let Some(guard) = self.vm_cladefs_guard.take()
            && let Err(e) = guard.close().await
        {
            log::warn!("machined: closing per-VM cladefs socket: {e}");
        }
        if let Some(grant) = self.caller_mem_grant.take() {
            if aborted_before_connect {
                grant.restore();
            } else {
                let mut g = grant;
                g.disarm();
            }
        }
        if let Some(cg) = self.cgroup.take() {
            // Already shutting down. No new work depends on this cleanup.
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
        let jail = self.jail;
        // Already shutting down. No new work depends on this cleanup.
        let _ = tokio::task::spawn_blocking(move || jail.cleanup()).await;
    }
}
