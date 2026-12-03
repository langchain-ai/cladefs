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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{oneshot, watch};
use tonic::{Code, Status};

use crate::helper::wire::{self, Command, Event, How, Reply, command, event};
use crate::proto;
use crate::vmm::{Ended, RestoreSpec, SnapshotCmd, SnapshotReply, StartContext};

/// A running (or suspended) machine, in its helper. Dropping it stops it, and kills its helper.
pub(crate) struct Vm {
    /// Its helper's process ID.
    pid: u32,
    vsock_socket: PathBuf,
    cpu_fingerprint: String,
    shared: Arc<Shared>,
    ended: watch::Receiver<Option<Ended>>,
    next_cmd: AtomicU64,
}

/// What a [`Vm`] and the task reading its helper share.
struct Shared {
    /// machined's end of the helper's socket; None once the helper is gone.
    to: tokio::sync::Mutex<Option<OwnedWriteHalf>>,
    /// In-flight commands awaiting their [`Reply`] from the helper.
    pending: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
}

/// The helper binary of this machined: `machined-vm`, beside machined's own.
pub(crate) fn default_helper() -> std::io::Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("machined-vm"))
}

impl Vm {
    /// Starts `helper` and boots the machine of `spec` (its paths in `images`).
    pub(crate) async fn start(
        ctx: StartContext,
        spec: proto::MachineSpec,
        console: impl Write + Send + 'static,
    ) -> Result<Self, Status> {
        let start = wire::Start {
            protocol: wire::PROTOCOL,
            spec: Some(spec),
            images: ctx.images.to_string_lossy().into_owned(),
            vsock_socket: ctx.vsock_socket.to_string_lossy().into_owned(),
            cladefs_socket: ctx.cladefs_socket.to_string_lossy().into_owned(),
            restore: None,
        };
        let (vm, _restored) = Self::spawn(&ctx.helper, start, ctx.vsock_socket, console).await?;
        Ok(vm)
    }

    /// Starts `helper` and restores a machine from a snapshot, returning `(Vm, restored_spec)`.
    pub(crate) async fn restore(
        ctx: StartContext,
        restore: RestoreSpec,
        console: impl Write + Send + 'static,
    ) -> Result<(Self, proto::MachineSpec), Status> {
        let start = wire::Start {
            protocol: wire::PROTOCOL,
            spec: None,
            images: ctx.images.to_string_lossy().into_owned(),
            vsock_socket: ctx.vsock_socket.to_string_lossy().into_owned(),
            cladefs_socket: ctx.cladefs_socket.to_string_lossy().into_owned(),
            restore: Some(wire::Restore {
                snapshot_path: restore.snapshot_path,
                memory_path: restore.memory_path,
                memory_backend_socket: restore.memory_backend_socket,
                root: restore.root,
                network: restore.network,
                vsock_listen_ports: restore.vsock_listen_ports,
                resume: restore.resume,
            }),
        };
        let (vm, restored) = Self::spawn(&ctx.helper, start, ctx.vsock_socket, console).await?;
        let Some(spec) = restored else {
            vm.stop();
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
    ) -> Result<(Self, Option<proto::MachineSpec>), Status> {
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
        let shared = Arc::new(Shared {
            to: tokio::sync::Mutex::new(Some(to)),
            pending: Mutex::new(HashMap::new()),
        });
        let sent = async {
            let mut to = shared.to.lock().await;
            wire::write(to.as_mut().expect("just made"), &start).await
        };
        if let Err(e) = sent.await {
            // Reap the spawned helper before returning an error so restore reservations cannot
            // release while the child process is still alive (review 437 #2766).
            shared.to.lock().await.take();
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(Status::internal(format!("starting the helper: {e}")));
        }
        let (started_tx, started) = oneshot::channel();
        let (ended_tx, ended) = watch::channel(None);
        let reading = shared.clone();
        tokio::spawn(async move {
            let how = read_events(&mut from, started_tx, &reading, console).await;
            let how = match how {
                Some(how) => how,
                None => {
                    let status = child.wait().await;
                    Ended::Failed(format!(
                        "its helper process ended with no word of the machine ({})",
                        status.map_or_else(|e| e.to_string(), |s| s.to_string())
                    ))
                }
            };
            reading.to.lock().await.take();
            reading.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
            if let Err(e) = child.wait().await {
                log::warn!("machined: waiting for a helper: {e}");
            }
            ended_tx.send_replace(Some(how));
        });
        let started = match started.await {
            Ok(Ok(started)) => started,
            Ok(Err(status)) => {
                // Close our write half so the helper cannot block on stdin, and wait until the
                // reader task finishes reaping `child.wait()` before returning `Err(status)` so
                // `Machines::restore` never releases its reservation while the helper is still
                // alive (board 15699, review 437 #2766).
                shared.to.lock().await.take();
                let mut ended = ended.clone();
                let _ = ended.wait_for(Option::is_some).await;
                return Err(status);
            }
            Err(_) => {
                let mut ended = ended.clone();
                let how = ended.wait_for(Option::is_some).await.ok().and_then(|h| h.clone());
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

    /// Stops the machine (its helper then frees it and ends): [`wait`](Self::wait) says when.
    pub(crate) fn stop(&self) {
        let shared = self.shared.clone();
        tokio::spawn(async move { send_stop(&shared).await });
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
        let id = self.next_cmd.fetch_add(1, Ordering::Relaxed);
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
                    let _ = started.send(Ok(info));
                }
            }
            event::Kind::Console(data) => {
                let _ = console.write_all(&data);
            }
            event::Kind::Reply(reply) => {
                if let Some(tx) =
                    shared.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&reply.id)
                {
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
                            let _ = started.send(Err(status));
                        }
                        Ended::Failed(ended.detail)
                    }
                    Ok(How::Failed | How::Unspecified) | Err(_) => Ended::Failed(ended.detail),
                };
                return Some(how);
            }
        }
    }
}
