// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-VM jail, sockets, memory cell, network and cgroup lifetimes.

use std::io::Write;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::watch;
use tonic::Status;

use super::fc_process::{ChildKillOnDrop, spawn_console_pump, spawn_firecracker};
use super::{AttachedExtraDisk, NEXT_VM_SEQ, or_cancelled};
use crate::vmm::cgroup::VmCgroup;
use crate::vmm::jail::{self, CallerSocketGrant, VmJail};
use crate::vmm::net_linux::LinuxNetwork;
use crate::vmm::vsock_bridge::VsockBridge;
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
