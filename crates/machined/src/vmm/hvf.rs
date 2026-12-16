// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! macOS Hypervisor.framework VMM backend: each machine runs in a `machined-vm` helper process
//! (`crate::helper`, board 13460) spoken to over its standard input (`helper::wire`).

use std::collections::HashMap;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{mpsc, oneshot, watch};
use tonic::{Code, Status};

use crate::cladefs::CladefsBackend;
use crate::helper::wire::{self, Command, Event, How, Reply, command, event};
use crate::proto;
use crate::vmm::{Ended, RestoreSpec, SnapshotCmd, SnapshotReply, StartContext};

/// How long [`Vm::stop`] waits for a cooperative `Stop` before escalating to `SIGTERM` (matching
/// Linux Firecracker's `STOP_GRACE`; board 14210).
const STOP_GRACE: Duration = Duration::from_secs(2);
/// Additional grace after `SIGTERM` before escalating to unconditional `SIGKILL`.
const KILL_GRACE: Duration = Duration::from_millis(250);

/// A running (or suspended) machine, in its helper. Dropping it stops it, and kills its helper.
pub(crate) struct Vm {
    /// Its helper's process ID.
    pid: u32,
    vsock_socket: PathBuf,
    cpu_fingerprint: String,
    shared: Arc<Shared>,
    ended: watch::Receiver<Option<Ended>>,
    next_cmd: AtomicU64,
    stop_grace: Duration,
    kill_grace: Duration,
}

/// What a [`Vm`] and the task reading its helper share.
struct Shared {
    pid: u32,
    /// machined's end of the helper's socket; None once the helper is gone.
    to: tokio::sync::Mutex<Option<OwnedWriteHalf>>,
    /// In-flight commands awaiting their [`Reply`] from the helper.
    pending: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    /// Set once [`Vm::stop`] is called so escalation runs once and signal termination reports
    /// [`Ended::Stopped`] (matching Linux Firecracker's `stop_requested`).
    stop_requested: AtomicBool,
    /// Sends escalation signals (`SIGTERM` / `SIGKILL`) to the helper's owning task so signals are
    /// delivered only while `child` is still unreaped (no PID-reuse race).
    signal_tx: mpsc::UnboundedSender<libc::c_int>,
}

/// The helper binary of this machined: `machined-vm`, beside machined's own.
pub(crate) fn default_helper() -> std::io::Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("machined-vm"))
}

/// Maps a `libcladefs::Errno` to the corresponding gRPC [`Status`].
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

fn per_vm_cladefs_socket(vsock_socket: &Path) -> PathBuf {
    let mut os = vsock_socket.as_os_str().to_os_string();
    os.push(".c");
    PathBuf::from(os)
}

impl Vm {
    /// Starts `helper` and boots the machine of `spec` (its paths in `images`).
    pub(crate) async fn start(
        ctx: StartContext,
        spec: proto::MachineSpec,
        console: impl Write + Send + 'static,
    ) -> Result<Self, Status> {
        let cladefs_setup = match (&ctx.cladefs, &spec.root) {
            (Some(daemon), Some(root)) => {
                let mut grants = Vec::with_capacity(1 + spec.extra_disks.len());
                grants.push(libcladefs::VmCellGrant {
                    version: 0,
                    cell: libcladefs::CellId { tenant: root.tenant, id: root.cell },
                    read_only: false,
                });
                for disk in &spec.extra_disks {
                    let cell = disk.cell.ok_or_else(|| {
                        Status::invalid_argument(format!(
                            "extra_disks {:?}: missing cell",
                            disk.tag
                        ))
                    })?;
                    grants.push(libcladefs::VmCellGrant {
                        version: 0,
                        cell: libcladefs::CellId { tenant: cell.tenant, id: cell.cell },
                        read_only: disk.read_only,
                    });
                }
                Some((daemon.clone(), grants))
            }
            _ => None,
        };
        let start = wire::Start {
            protocol: wire::PROTOCOL,
            spec: Some(spec),
            images: ctx.images.to_string_lossy().into_owned(),
            vsock_socket: ctx.vsock_socket.to_string_lossy().into_owned(),
            cladefs_socket: String::new(),
            restore: None,
        };
        let (vm, _restored) =
            Self::spawn(&ctx.helper, start, ctx.vsock_socket, console, ctx.cancel, cladefs_setup)
                .await?;
        Ok(vm)
    }

    /// Starts `helper` and restores a machine from a snapshot, returning `(Vm, restored_spec)`.
    pub(crate) async fn restore(
        ctx: StartContext,
        restore: RestoreSpec,
        console: impl Write + Send + 'static,
    ) -> Result<(Self, proto::MachineSpec), Status> {
        // Construct per-VM cladefsd grants strictly from the trusted `RestoreMachineRequest`
        // (never reading the untrusted snapshot in the parent, avoiding both TOCTOU and blocking
        // on nonregular paths; review 593 #3777, #3778, #3788). The helper verifies that the
        // snapshot's recorded read-only tags match `restore.extra_disks` before opening any cell.
        let cladefs_setup = match (&ctx.cladefs, &restore.root) {
            (Some(daemon), Some(root)) => {
                let mut grants = Vec::with_capacity(1 + restore.extra_disks.len());
                grants.push(libcladefs::VmCellGrant {
                    version: 0,
                    cell: libcladefs::CellId { tenant: root.tenant, id: root.cell },
                    read_only: false,
                });
                for disk in &restore.extra_disks {
                    let cell = disk.cell.ok_or_else(|| {
                        Status::invalid_argument(format!(
                            "extra_disks {:?}: missing cell",
                            disk.tag
                        ))
                    })?;
                    grants.push(libcladefs::VmCellGrant {
                        version: 0,
                        cell: libcladefs::CellId { tenant: cell.tenant, id: cell.cell },
                        read_only: disk.read_only,
                    });
                }
                Some((daemon.clone(), grants))
            }
            _ => None,
        };
        let start = wire::Start {
            protocol: wire::PROTOCOL,
            spec: None,
            images: ctx.images.to_string_lossy().into_owned(),
            vsock_socket: ctx.vsock_socket.to_string_lossy().into_owned(),
            cladefs_socket: String::new(),
            restore: Some(wire::Restore {
                snapshot_path: restore.snapshot_path,
                memory_path: restore.memory_path,
                memory_backend_socket: restore.memory_backend_socket,
                root: restore.root,
                network: restore.network,
                vsock_listen_ports: restore.vsock_listen_ports,
                resume: restore.resume,
                extra_disks: restore.extra_disks,
            }),
        };
        let (vm, restored) =
            Self::spawn(&ctx.helper, start, ctx.vsock_socket, console, ctx.cancel, cladefs_setup)
                .await?;
        let Some(spec) = restored else {
            vm.stop();
            // Reap on teardown. The child may already be gone.
            let _ = vm.wait().await;
            return Err(Status::internal("helper restored a machine without reporting its spec"));
        };
        Ok((vm, spec))
    }

    async fn spawn(
        helper: &Path,
        start: wire::Start,
        vsock_socket: PathBuf,
        console: impl Write + Send + 'static,
        cancel: watch::Receiver<bool>,
        cladefs_setup: Option<(CladefsBackend, Vec<libcladefs::VmCellGrant>)>,
    ) -> Result<(Self, Option<proto::MachineSpec>), Status> {
        Self::spawn_with_grace(
            helper,
            start,
            vsock_socket,
            console,
            cancel,
            cladefs_setup,
            STOP_GRACE,
            KILL_GRACE,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_with_grace(
        helper: &Path,
        mut start: wire::Start,
        vsock_socket: PathBuf,
        console: impl Write + Send + 'static,
        mut cancel: watch::Receiver<bool>,
        cladefs_setup: Option<(CladefsBackend, Vec<libcladefs::VmCellGrant>)>,
        stop_grace: Duration,
        kill_grace: Duration,
    ) -> Result<(Self, Option<proto::MachineSpec>), Status> {
        if *cancel.borrow() {
            return Err(Status::cancelled("machine startup cancelled"));
        }
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()
            .map_err(|e| Status::resource_exhausted(format!("a helper's socket: {e}")))?;
        // Prepare and register the parent end of the socket pair BEFORE spawning the helper so no
        // fallible socket setup can return early and drop `child` before reaping it (review 439
        // #2799).
        ours.set_nonblocking(true)
            .map_err(|e| Status::internal(format!("a helper's socket: {e}")))?;
        let (mut from, to) = tokio::net::UnixStream::from_std(ours)
            .map_err(|e| Status::internal(format!("a helper's socket: {e}")))?
            .into_split();
        let mut child = tokio::process::Command::new(helper)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                Status::internal(format!("starting the helper {}: {e}", helper.display()))
            })?;
        let pid = child.id().unwrap_or(0);
        // No representable PID means there is no signal target.
        let child_pid = child.id().and_then(|id| libc::pid_t::try_from(id).ok());
        // Bind the per-VM cell-scoped cladefsd socket strictly to this helper's OS peer PID
        // (`LOCAL_PEERPID`) BEFORE sending `wire::Start` so sibling helpers running under the same
        // service UID cannot connect to each other's scoped sockets (review 593 #3787).
        let cladefs_guard = if let Some((daemon, grants)) = cladefs_setup {
            if pid == 0 {
                // Reap on teardown. The child may already be gone.
                let _ = child.kill().await;
                // Reap on teardown. The child may already be gone.
                let _ = child.wait().await;
                return Err(Status::internal("spawned helper exited before reporting its PID"));
            }
            let sock = per_vm_cladefs_socket(&vsock_socket);
            // Keep the PID reserved until a pending bind yields its guard.
            // The cancellable write below closes that guard before reaping.
            match daemon.serve_vm_cells(grants, &sock, None, None, Some(pid)).await {
                Ok(guard) => {
                    start.cladefs_socket = sock.to_string_lossy().into_owned();
                    Some(guard)
                }
                Err(e) => {
                    // Reap on teardown. The child may already be gone.
                    let _ = child.kill().await;
                    // Reap on teardown. The child may already be gone.
                    let _ = child.wait().await;
                    return Err(errno_status("serving per-VM cladefs socket", e));
                }
            }
        } else {
            None
        };
        let (signal_tx, mut signal_rx) = mpsc::unbounded_channel::<libc::c_int>();
        let shared = Arc::new(Shared {
            pid,
            to: tokio::sync::Mutex::new(Some(to)),
            pending: Mutex::new(HashMap::new()),
            stop_requested: AtomicBool::new(false),
            signal_tx,
        });
        let sent = async {
            let mut to = shared.to.lock().await;
            wire::write(to.as_mut().expect("just made"), &start).await
        };
        let sent_res = tokio::select! {
            biased;
            res = sent => Some(res),
            _ = cancel.wait_for(|&c| c) => None,
        };
        match sent_res {
            None => {
                shared.stop_requested.store(true, Ordering::Release);
                shared.to.lock().await.take();
                if let Some(guard) = cladefs_guard
                    && let Err(e) = guard.close().await
                {
                    log::error!("machined: closing per-VM cladefs socket for pid {pid}: {e}");
                }
                // Reap on teardown. The child may already be gone.
                let _ = child.kill().await;
                // Reap on teardown. The child may already be gone.
                let _ = child.wait().await;
                return Err(Status::cancelled("machine startup cancelled"));
            }
            Some(Err(e)) => {
                // Reap the spawned helper before returning an error so restore reservations cannot
                // release while the child process is still alive (review 437 #2766).
                shared.to.lock().await.take();
                if let Some(guard) = cladefs_guard
                    && let Err(e) = guard.close().await
                {
                    log::error!("machined: closing per-VM cladefs socket for pid {pid}: {e}");
                }
                // Reap on teardown. The child may already be gone.
                let _ = child.kill().await;
                // Reap on teardown. The child may already be gone.
                let _ = child.wait().await;
                return Err(Status::internal(format!("starting the helper: {e}")));
            }
            Some(Ok(())) => {}
        }
        let (started_tx, started) = oneshot::channel();
        let (ended_tx, ended) = watch::channel(None);
        let reading = shared.clone();
        tokio::spawn(async move {
            // Keep accepting escalation through the entire teardown. After Ended a
            // command may still hold the writer while blocked on the helper's
            // full socket. Only killing the helper can unblock that write.
            let lifecycle = async {
                let how = read_events(&mut from, started_tx, &reading, console).await;
                reading.to.lock().await.take();
                reading.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
                // Unlink the PID-scoped listener before wait can recycle the PID.
                if let Some(guard) = cladefs_guard
                    && let Err(e) = guard.close().await
                {
                    log::error!("machined: closing per-VM cladefs socket for pid {pid}: {e}");
                }
                (how, child.wait().await)
            };
            tokio::pin!(lifecycle);
            let (how, status) = loop {
                tokio::select! {
                    biased;
                    result = &mut lifecycle => break result,
                    Some(sig) = signal_rx.recv() => {
                        if let Some(pid) = child_pid {
                            // SAFETY: Only lifecycle can reap this child, and it
                            // returns in the same poll as wait, before this arm.
                            if unsafe { libc::kill(pid, sig) } != 0 {
                                log::warn!("machined: signal {sig} to helper {pid}: {}",
                                    std::io::Error::last_os_error());
                            }
                        }
                    }
                }
            };
            let how = match how {
                Some(how) => {
                    if let Err(e) = status {
                        log::warn!("machined: waiting for a helper: {e}");
                    }
                    how
                }
                None if reading.stop_requested.load(Ordering::Acquire) => Ended::Stopped,
                None => Ended::Failed(format!(
                    "its helper process ended with no word of the machine ({})",
                    status.map_or_else(|e| e.to_string(), |s| s.to_string())
                )),
            };
            ended_tx.send_replace(Some(how));
        });
        let started_res = tokio::select! {
            biased;
            res = started => Some(res),
            _ = cancel.wait_for(|&c| c) => None,
        };
        let started = match started_res {
            None => {
                // Forced deletion interrupted startup (review 550 #3563): close stdin, escalate
                // SIGTERM -> SIGKILL, and reap the helper before returning so no orphan lives past
                // DeleteMachine.
                shared.stop_requested.store(true, Ordering::Release);
                shared.to.lock().await.take();
                // A closed channel means the receiver has gone.
                let _ = shared.signal_tx.send(libc::SIGTERM);
                let mut ended = ended.clone();
                if tokio::time::timeout(kill_grace, ended.wait_for(Option::is_some)).await.is_err()
                {
                    // A closed channel means the receiver has gone.
                    let _ = shared.signal_tx.send(libc::SIGKILL);
                    // Closing the channel also ends the wait.
                    let _ = ended.wait_for(Option::is_some).await;
                }
                return Err(Status::cancelled("machine startup cancelled"));
            }
            Some(Ok(Ok(started))) => started,
            Some(Ok(Err(status))) => {
                // Close our write half so the helper cannot block on stdin, and wait until the
                // reader task finishes reaping `child.wait()` before returning `Err(status)` so
                // `Machines::restore` never releases its reservation while the helper is still
                // alive (board 15699, review 437 #2766). Escalate to SIGKILL if it hangs on exit.
                shared.to.lock().await.take();
                let mut ended = ended.clone();
                if tokio::time::timeout(stop_grace, ended.wait_for(Option::is_some)).await.is_err()
                {
                    // A closed channel means the receiver has gone.
                    let _ = shared.signal_tx.send(libc::SIGKILL);
                    // Closing the channel also ends the wait.
                    let _ = ended.wait_for(Option::is_some).await;
                }
                return Err(status);
            }
            // Wait for exit with a bound even if the stop reply was lost.
            Some(Err(_)) => {
                let mut ended = ended.clone();
                if tokio::time::timeout(stop_grace, ended.wait_for(Option::is_some)).await.is_err()
                {
                    // A closed channel means the receiver has gone.
                    let _ = shared.signal_tx.send(libc::SIGKILL);
                    // Closing the channel also ends the wait.
                    let _ = ended.wait_for(Option::is_some).await;
                }
                let how = ended.borrow().clone();
                return Err(Status::failed_precondition(match how {
                    Some(Ended::Failed(why)) => why,
                    other => format!("the machine ended as it started: {other:?}"),
                }));
            }
        };
        Ok((
            Self {
                pid,
                vsock_socket,
                cpu_fingerprint: started.cpu_fingerprint,
                shared,
                ended,
                next_cmd: AtomicU64::new(1),
                stop_grace,
                kill_grace,
            },
            started.restored_spec,
        ))
    }

    /// Its helper's process ID.
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// The Unix socket its helper serves its guest's vsock at (Firecracker's protocol).
    pub(crate) fn vsock_socket(&self) -> &Path {
        &self.vsock_socket
    }

    /// The host CPU fingerprint reported by the helper.
    pub(crate) fn cpu_fingerprint(&self) -> &str {
        &self.cpu_fingerprint
    }

    /// Stops the machine (cooperative `Stop`, escalating to `SIGTERM` after [`STOP_GRACE`] and
    /// `SIGKILL` after [`KILL_GRACE`] if the helper does not exit): [`wait`](Self::wait) says when.
    pub(crate) fn stop(&self) {
        if self.shared.stop_requested.swap(true, Ordering::AcqRel) {
            return;
        }
        let shared = self.shared.clone();
        let mut ended = self.ended.clone();
        let stop_grace = self.stop_grace;
        let kill_grace = self.kill_grace;
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + stop_grace;
            // Bound the cooperative `Stop` write within `stop_grace` so a wedged helper with a
            // full stdin socket buffer cannot delay signal escalation.
            let _ = tokio::time::timeout_at(deadline, send_stop(&shared)).await;
            if tokio::time::timeout_at(deadline, ended.wait_for(Option::is_some)).await.is_ok() {
                return;
            }
            log::warn!(
                "machined: helper pid {} did not exit within {:?} after Stop; escalating to SIGTERM",
                shared.pid,
                stop_grace,
            );
            if let Ok(mut to) = shared.to.try_lock() {
                to.take();
            }
            // A closed channel means the receiver has gone.
            let _ = shared.signal_tx.send(libc::SIGTERM);
            if tokio::time::timeout(kill_grace, ended.wait_for(Option::is_some)).await.is_ok() {
                return;
            }
            log::warn!(
                "machined: helper pid {} did not exit within {:?} after SIGTERM; escalating to SIGKILL",
                shared.pid,
                kill_grace,
            );
            // A closed channel means the receiver has gone.
            let _ = shared.signal_tx.send(libc::SIGKILL);
        });
    }

    /// Pauses the machine's vCPUs and device thread.
    pub(crate) async fn pause(&self) -> Result<(), Status> {
        self.command(command::Kind::Pause(wire::Empty {})).await.map(|_| ())
    }

    /// Resumes the paused machine.
    pub(crate) async fn resume(&self) -> Result<(), Status> {
        self.command(command::Kind::Resume(wire::Empty {})).await.map(|_| ())
    }

    /// Takes a snapshot of the paused machine.
    pub(crate) async fn snapshot(&self, cmd: SnapshotCmd) -> Result<SnapshotReply, Status> {
        let wire_cmd = wire::SnapshotCmd {
            snapshot_path: cmd.snapshot_path,
            memory_path: cmd.memory_path,
            for_migration: cmd.for_migration,
        };
        let reply = self
            .command(command::Kind::Snapshot(wire_cmd))
            .await?
            .ok_or_else(|| Status::internal("helper answered Snapshot without a result"))?;
        Ok(SnapshotReply {
            memory_tenant: reply.memory_tenant,
            memory_cell: reply.memory_cell,
            memory_version: reply.memory_version,
            memory_ephemeral: reply.memory_ephemeral,
            cpu_fingerprint: reply.cpu_fingerprint,
        })
    }

    /// Releases the paused machine's extent store cells.
    pub(crate) async fn release_cells(&self) -> Result<(), Status> {
        self.command(command::Kind::ReleaseCells(wire::Empty {})).await.map(|_| ())
    }

    /// Reopens the paused machine's released extent store cells.
    pub(crate) async fn reopen_cells(&self) -> Result<(), Status> {
        self.command(command::Kind::ReopenCells(wire::Empty {})).await.map(|_| ())
    }

    async fn command(&self, kind: command::Kind) -> Result<Option<wire::SnapshotReply>, Status> {
        // Include lock acquisition and the write. A late reply could describe
        // a successful pause or release, so an ambiguous timeout stops the VM.
        let bound = match &kind {
            // Persist alone gets 120s after writing the state and private pages.
            command::Kind::Snapshot(_) => Duration::from_secs(180),
            _ => Duration::from_secs(30),
        };
        self.command_within(kind, bound).await
    }

    async fn command_within(
        &self,
        kind: command::Kind,
        bound: Duration,
    ) -> Result<Option<wire::SnapshotReply>, Status> {
        let id = self.next_cmd.fetch_add(1, Ordering::Relaxed);
        let snapshot = matches!(kind, command::Kind::Snapshot(_));
        let mut written = false;
        match tokio::time::timeout(bound, self.exchange(id, kind, &mut written)).await {
            Ok(result) => result,
            // Report the missed deadline after removing the stale reply slot.
            Err(_) => {
                self.shared.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                // A complete snapshot command leaves the machine paused.
                // The helper serializes later commands behind it. A partial
                // write, however, leaves the command stream unusable.
                if !snapshot || !written {
                    self.stop();
                }
                Err(Status::deadline_exceeded("machine helper command timed out"))
            }
        }
    }

    async fn exchange(
        &self,
        id: u64,
        kind: command::Kind,
        written: &mut bool,
    ) -> Result<Option<wire::SnapshotReply>, Status> {
        let (tx, rx) = oneshot::channel();
        self.shared.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(id, tx);
        let write_res = {
            let mut to = self.shared.to.lock().await;
            match to.as_mut() {
                Some(w) => wire::write(w, &Command { id, kind: Some(kind) }).await,
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "the machine's helper has exited",
                )),
            }
        };
        if let Err(e) = write_res {
            self.shared.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            return Err(Status::failed_precondition(format!("machine helper unavailable: {e}")));
        }
        *written = true;
        let reply = rx.await.map_err(|_| {
            Status::failed_precondition("the machine's helper exited while handling the request")
        })?;
        let code = Code::from_i32(reply.code);
        if code != Code::Ok {
            return Err(Status::new(code, reply.message));
        }
        Ok(reply.snapshot)
    }

    /// Waits until the machine has ended and its helper is gone; says how.
    pub(crate) async fn wait(&self) -> Ended {
        let mut ended = self.ended.clone();
        // Missing exit status is handled as a lost worker below.
        let how = ended.wait_for(Option::is_some).await.ok().and_then(|h| h.clone());
        how.unwrap_or_else(|| Ended::Failed("its helper's reader went".into()))
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Tells the helper to stop the machine, if it is still there.
async fn send_stop(shared: &Shared) {
    if let Some(to) = shared.to.lock().await.as_mut()
        && let Err(e) =
            wire::write(to, &Command { id: 0, kind: Some(command::Kind::Stop(wire::Empty {})) })
                .await
    {
        log::debug!("machined: a helper's socket: {e}");
    }
}

/// Reads the helper's events until its end: how the machine ended, or None if the helper went
/// without saying.
async fn read_events(
    from: &mut tokio::net::unix::OwnedReadHalf,
    started: oneshot::Sender<Result<wire::Started, Status>>,
    shared: &Shared,
    mut console: impl Write,
) -> Option<Ended> {
    let mut started = Some(started);
    loop {
        let event = match wire::read::<_, Event>(from).await {
            Ok(Some(Event { kind: Some(event) })) => event,
            Ok(Some(Event { kind: None })) => continue,
            Ok(None) => return None,
            Err(e) => {
                log::warn!("machined: a helper's socket: {e}");
                return None;
            }
        };
        match event {
            event::Kind::Started(info) => {
                if let Some(started) = started.take() {
                    // A closed channel means the receiver has gone.
                    let _ = started.send(Ok(*info));
                }
            }
            event::Kind::Console(data) => {
                // Diagnostic output only. The console consumer may be gone.
                let _ = console.write_all(&data);
            }
            event::Kind::Reply(reply) => {
                if let Some(tx) =
                    shared.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&reply.id)
                {
                    // A closed channel means the receiver has gone.
                    let _ = tx.send(reply);
                }
            }
            event::Kind::Ended(ended) => {
                let how = match How::try_from(ended.how) {
                    Ok(How::Stopped) => Ended::Stopped,
                    Ok(How::Poweroff) => Ended::Poweroff,
                    Ok(How::Reset) => Ended::Reset,
                    Ok(How::Shutdown) => Ended::Shutdown,
                    Ok(How::BootFailed) => {
                        if let Some(started) = started.take() {
                            let status = Status::new(ended.code.into(), ended.detail.clone());
                            // A closed channel means the receiver has gone.
                            let _ = started.send(Err(status));
                        }
                        Ended::Failed(ended.detail)
                    }
                    // Translate the failure to the caller's error type.
                    Ok(How::Failed | How::Unspecified) | Err(_) => Ended::Failed(ended.detail),
                };
                return Some(how);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper can report its end while a command is stuck writing to it.
    /// Exercise the child owner through waitpid, including the gap after Ended.
    #[tokio::test]
    async fn stop_reaps_helper_that_ends_during_a_blocked_write() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("helper");
        let mut started = Vec::new();
        let mut ended = Vec::new();
        wire::write(&mut started, &Event { kind: Some(event::Kind::Started(Box::default())) })
            .await
            .unwrap();
        wire::write(
            &mut ended,
            &Event {
                kind: Some(event::Kind::Ended(wire::Ended {
                    how: How::Poweroff.into(),
                    ..Default::default()
                })),
            },
        )
        .await
        .unwrap();
        // Read just the header of the next command, then leave its payload
        // queued. The child has a finite lifetime even if escalation fails.
        std::fs::write(
            &helper,
            format!(
                r#"#!/usr/bin/python3
import signal, socket, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
s = socket.socket(fileno=0)
def read(n):
    assert len(s.recv(n, socket.MSG_WAITALL)) == n
read(4) # empty Start
s.sendall(bytes({started:?}))
read(4)
s.sendall(bytes({ended:?}))
time.sleep(10)
"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (_cancel, rx) = watch::channel(false);
        let (vm, _) = Vm::spawn_with_grace(
            &helper,
            wire::Start::default(),
            PathBuf::new(),
            std::io::sink(),
            rx,
            None,
            Duration::from_millis(100),
            Duration::from_millis(100),
        )
        .await
        .unwrap();
        let command = vm.command(command::Kind::Snapshot(wire::SnapshotCmd {
            snapshot_path: "x".repeat(wire::MAX_FRAME / 2),
            ..Default::default()
        }));
        tokio::pin!(command);
        tokio::select! {
            biased;
            result = &mut command => panic!("command completed before stop: {result:?}"),
            () = tokio::task::yield_now() => {}
        }
        vm.stop();
        tokio::time::timeout(Duration::from_secs(3), async {
            let (result, how) = tokio::join!(command, vm.wait());
            assert!(result.is_err());
            // EOF after stop also produces Stopped. Only the event can report Poweroff.
            assert!(matches!(how, Ended::Poweroff));
        })
        .await
        .expect("a blocked command prevented helper reap");
    }

    #[tokio::test]
    async fn stalled_helper_cannot_hold_the_command_or_prevent_escalation() {
        let (socket, _stalled_helper) = tokio::net::UnixStream::pair().unwrap();
        let (signal_tx, mut signals) = mpsc::unbounded_channel();
        let (_end_tx, ended) = watch::channel(None);
        let vm = Vm {
            pid: 0,
            vsock_socket: PathBuf::new(),
            cpu_fingerprint: String::new(),
            shared: Arc::new(Shared {
                pid: 0,
                to: tokio::sync::Mutex::new(Some(socket.into_split().1)),
                pending: Mutex::new(HashMap::new()),
                stop_requested: AtomicBool::new(false),
                signal_tx,
            }),
            ended,
            next_cmd: AtomicU64::new(1),
            stop_grace: Duration::from_millis(10),
            kill_grace: Duration::from_millis(10),
        };
        // A slow snapshot on a paused VM can finish after the caller's
        // deadline. Its late reply must not stop or resume the guest.
        let snapshot = command::Kind::Snapshot(wire::SnapshotCmd::default());
        let err = vm.command_within(snapshot, Duration::from_millis(10)).await.unwrap_err();
        assert_eq!(err.code(), Code::DeadlineExceeded);
        assert!(!vm.shared.stop_requested.load(Ordering::Acquire));
        assert!(vm.shared.pending.lock().unwrap().is_empty());

        // Even the cooperative Stop cannot write while this lock is held.
        let _blocked_write = vm.shared.to.lock().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            let pause = command::Kind::Pause(wire::Empty {});
            let err = vm.command_within(pause, Duration::from_millis(10)).await.unwrap_err();
            assert_eq!(err.code(), Code::DeadlineExceeded);
            assert!(vm.shared.pending.lock().unwrap().is_empty());
            assert_eq!(signals.recv().await, Some(libc::SIGTERM));
            assert_eq!(signals.recv().await, Some(libc::SIGKILL));
        })
        .await
        .expect("a stalled helper blocked shutdown");
    }
}
