// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Firecracker child ownership, spawning, console and log handling.

use std::io::{Read as _, Seek as _, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde_json::Value;
use tokio::io::unix::AsyncFd;
use tokio::net::UnixStream;
use tokio::sync::{oneshot, watch};
use tonic::Status;

use super::{MAX_FC_LOG_READ_BYTES, MAX_FC_LOG_TAIL_BYTES, open_regular_nofollow};
use crate::vmm::fc_http;
use crate::vmm::jail::{self, JailSpawnPlan};

/// Ensures a newly spawned Firecracker child is killed immediately if `Vm::start` / `Vm::restore`
/// is cancelled or drops early before handing ownership to `Vm::finish_spawn`.
pub(super) struct ChildKillOnDrop(Option<Child>);

impl ChildKillOnDrop {
    pub(super) fn new(child: Child) -> Self {
        Self(Some(child))
    }

    pub(super) fn as_ref(&self) -> &Child {
        self.0.as_ref().expect("ChildKillOnDrop active")
    }

    pub(super) fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("ChildKillOnDrop active")
    }

    pub(super) async fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            // Already shutting down. No new work depends on this cleanup.
            let _ = tokio::task::spawn_blocking(move || {
                // Reap on teardown. The child may already be gone.
                let _ = child.kill();
                // Reap on teardown. The child may already be gone.
                let _ = child.wait();
            })
            .await;
        }
    }

    pub(super) fn into_inner(mut self) -> Child {
        self.0.take().expect("ChildKillOnDrop active")
    }
}

impl Drop for ChildKillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            // Last resort if even the task awaiting the spawner disappeared.
            let _ = child.kill();
            // Reap even if the child exited before kill. Drop has no caller to notify.
            let _ = child.wait();
        }
    }
}

struct SpawnRequest {
    fc_id: String,
    jail_plan: JailSpawnPlan,
    netns_fd: Option<Arc<OwnedFd>>,
    reply: oneshot::Sender<std::io::Result<ChildKillOnDrop>>,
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
                    // A lost receiver drops the guard, even after send succeeds.
                    let _ = req.reply.send(res.map(ChildKillOnDrop::new));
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
        // Close the handoff pipe even if the child already exited.
        let _ = libc::close(rfd);
        if n == 1 && first[0] == b'-' {
            let wfd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC);
            if wfd >= 0 {
                // Close the handoff pipe even if the child already exited.
                let _ = libc::write(wfd, b"0\n".as_ptr().cast::<libc::c_void>(), 2);
                // Close the handoff pipe even if the child already exited.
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

pub(super) async fn spawn_firecracker(
    fc_id: &str,
    jail_plan: JailSpawnPlan,
    netns_fd: Option<Arc<OwnedFd>>,
    cancel: &watch::Receiver<bool>,
) -> Result<ChildKillOnDrop, Status> {
    if *cancel.borrow() {
        return Err(Status::cancelled("machine startup cancelled"));
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    firecracker_spawner()
        .send(SpawnRequest { fc_id: fc_id.to_owned(), jail_plan, netns_fd, reply: reply_tx })
        .map_err(|_| Status::internal("machined Firecracker spawner thread exited"))?;
    take_spawned(fc_id, cancel, reply_rx).await
}

/// Once submitted, retain the jail and UID lease until the spawner
/// answers and a cancelled child has actually been reaped.
pub(super) async fn take_spawned(
    fc_id: &str,
    cancel: &watch::Receiver<bool>,
    reply_rx: oneshot::Receiver<std::io::Result<ChildKillOnDrop>>,
) -> Result<ChildKillOnDrop, Status> {
    let mut child = reply_rx
        .await
        .map_err(|_| Status::internal("machined Firecracker spawner dropped reply"))?
        .map_err(|e| Status::internal(format!("spawning isolated Firecracker {fc_id}: {e}")))?;
    if *cancel.borrow() {
        child.kill_and_wait().await;
        return Err(Status::cancelled("machine startup cancelled"));
    }
    Ok(child)
}

pub(super) async fn initial_put(
    api: UnixStream,
    path: &str,
    body: &Value,
    timeout: Duration,
) -> Result<Option<Value>, Status> {
    fc_http::request_on(std::future::ready(Ok(api)), "PUT", path, Some(body), timeout).await
}

/// bind creates the path before listen. Retry only connection establishment and give the
/// first PUT this stream so a failed request (especially snapshot load) is never replayed.
pub(super) async fn wait_for_socket(
    api_sock: &Path,
    child: &mut Child,
    wait: Duration,
) -> Result<UnixStream, Status> {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};

    tokio::time::timeout(wait, async {
        loop {
            if let Some(st) = child
                .try_wait()
                .map_err(|e| Status::internal(format!("polling Firecracker process: {e}")))?
            {
                return Err(Status::failed_precondition(format!(
                    "firecracker exited before API socket was ready ({st})"
                )));
            }
            match UnixStream::connect(api_sock).await {
                Ok(stream) => return Ok(stream),
                Err(e) if matches!(e.kind(), NotFound | ConnectionRefused) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => {
                    return Err(Status::failed_precondition(format!(
                        "connecting to Firecracker API socket {}: {e}",
                        api_sock.display()
                    )));
                }
            }
        }
    })
    .await
    .map_err(|_| {
        Status::deadline_exceeded(format!(
            "firecracker API socket {} was not ready within {wait:?}",
            api_sock.display()
        ))
    })?
}

pub(super) fn spawn_console_pump(
    pipe: Option<OwnedFd>,
    console: Arc<std::sync::Mutex<impl Write + Send + 'static>>,
) {
    let Some(fd) = pipe else {
        return;
    };
    // SAFETY: valid owned pipe fd; setting O_NONBLOCK for Tokio AsyncFd polling.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            log::warn!("machined: cannot poll console pipe: {}", std::io::Error::last_os_error());
            return;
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
                // Stop forwarding on a failed read.
                Ok(Err(_)) => return,
                Ok(Ok(n)) => {
                    let mut out = console.lock().unwrap_or_else(|e| e.into_inner());
                    // Diagnostic output only. The console consumer may be gone.
                    let _ = out.write_all(&buf[..n]);
                }
                Err(_would_block) => {}
            }
        }
    });
}

pub(super) fn read_fc_log_tail(path: &Path) -> String {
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
