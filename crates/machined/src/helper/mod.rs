// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A machine's helper process (board 13460): the process its VM runs in, one per machine, which
//! machined starts (`machined-vm`, beside it) and manages over the socket that is the helper's
//! standard input (`wire`). Hypervisor.framework allows one VM per process, and a VM's process
//! is what its failures, its memory and its limits are scoped to, as Firecracker's is; machined,
//! the long-lived daemon with the API, keeps no VM of its own, and outlives any helper.
//!
//! The helper makes (or restores) its machine from the `Start` frame, serves the machine's vsock
//! socket itself (`vsock`, Firecracker's protocol), sends its console's bytes, runs it on a thread
//! of its own, and serves live-migration commands (`Pause`, `Resume`, `Snapshot`, `ReleaseCells`,
//! `ReopenCells`, `Stop`) between runs. machined's stop, or its end (the socket's gone), ends the
//! machine, and so the helper.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::Duration;

use libmachine::{
    ExitReason, ExtentDaemon, Machine, MemoryBackend, Snapshot, SnapshotOptions, SnapshotRam,
    StopHandle,
};
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{mpsc, oneshot};
use tonic::{Code, Status};

use crate::{checks, errors, proto, vsock};

pub(crate) mod wire;

use wire::{
    Command, Ended, Event, How, Reply, SnapshotCmd, SnapshotReply, Started, command, event,
};

/// Events queued for machined: past that, the console's writer waits.
const QUEUED: usize = 256;
/// The run thread only runs `Machine::run` and handles commands: 2 MiB stack for snapshot I/O.
const THREAD_STACK: usize = 2 << 20;

/// The helper's main: serves machined on its standard input until its machine ends. A failure
/// to speak to machined at all is the process's error; the machine's are told to machined.
pub fn main() -> io::Result<()> {
    struct Stderr;
    impl log::Log for Stderr {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() <= log::max_level()
        }
        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                eprintln!(
                    "{} machined-vm[{}] {}",
                    record.level(),
                    std::process::id(),
                    record.args()
                );
            }
        }
        fn flush(&self) {}
    }
    let level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|l| l.parse().ok())
        .unwrap_or(log::LevelFilter::Info);
    log::set_logger(&Stderr).map_err(io::Error::other)?;
    log::set_max_level(level);
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(serve())
}

/// Sends `kind` to machined; false once machined is gone.
async fn tell(events: &mpsc::Sender<Event>, kind: event::Kind) -> bool {
    events.send(Event { kind: Some(kind) }).await.is_ok()
}

fn ended(how: How, detail: impl Into<String>) -> event::Kind {
    event::Kind::Ended(Ended { how: how.into(), detail: detail.into(), code: 0 })
}

/// A machine that never ran, as `status` says.
fn boot_failed(status: &Status) -> event::Kind {
    let code = status.code().into();
    event::Kind::Ended(Ended { how: How::BootFailed.into(), detail: status.message().into(), code })
}

fn reply_ok(id: u64, snapshot: Option<SnapshotReply>) -> event::Kind {
    event::Kind::Reply(Reply { id, code: Code::Ok.into(), message: String::new(), snapshot })
}

fn reply_err(id: u64, status: &Status) -> event::Kind {
    event::Kind::Reply(Reply {
        id,
        code: status.code().into(),
        message: status.message().to_owned(),
        snapshot: None,
    })
}

/// The socket to machined, which is standard input.
fn control() -> io::Result<tokio::net::UnixStream> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: machined starts the helper with a socket as its standard input, which nothing else
    // of this process takes; it is owned from here on.
    let socket = unsafe { std::os::unix::net::UnixStream::from_raw_fd(0) };
    socket.set_nonblocking(true)?;
    tokio::net::UnixStream::from_std(socket)
}

async fn serve() -> io::Result<()> {
    let (mut from, to) = control()?.into_split();
    let (events, queued) = mpsc::channel(QUEUED);
    let writer = tokio::spawn(write_events(to, queued));
    let Some(start) = wire::read::<_, wire::Start>(&mut from).await? else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "a helper is started first"));
    };
    if start.protocol != wire::PROTOCOL {
        let why = format!(
            "machined speaks helper protocol {}, this helper {}",
            start.protocol,
            wire::PROTOCOL
        );
        tell(&events, boot_failed(&Status::failed_precondition(why))).await;
    } else {
        run(start, &mut from, events.clone()).await;
    }
    drop(events);
    writer.await.map_err(io::Error::other)?
}

/// Sends what is queued to machined, until the queue closes.
async fn write_events(mut to: OwnedWriteHalf, mut queued: mpsc::Receiver<Event>) -> io::Result<()> {
    while let Some(event) = queued.recv().await {
        wire::write(&mut to, &event).await?;
    }
    Ok(())
}

/// The machine's console: its bytes, sent to machined. It waits while machined's queue is full,
/// rather than drop what the guest wrote.
struct Console(mpsc::Sender<Event>);

impl Write for Console {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let event = Event { kind: Some(event::Kind::Console(buf.to_vec())) };
        // machined gone: the console has no reader, and the machine is stopping.
        let _ = self.0.blocking_send(event);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Shared interrupt handle so the memory backend reader thread can stop `Machine::run()`.
#[derive(Clone, Default)]
struct Interrupt(Arc<Mutex<Option<StopHandle>>>);

impl Interrupt {
    fn set(&self, stop: StopHandle) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
    }

    fn interrupt(&self) {
        if let Some(stop) = &*self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            stop.stop();
        }
    }
}

struct Built {
    machine: Machine,
    vsock_server: vsock::Server,
    backend: Option<MemoryBackend>,
    paused: bool,
    cpu_fingerprint: String,
    read_only_tags: Vec<String>,
    restored_spec: Option<proto::MachineSpec>,
}

/// Makes or restores the machine as `start` says and runs it to its end, handling commands from
/// machined between runs.
async fn run(
    start: wire::Start,
    from: &mut tokio::net::unix::OwnedReadHalf,
    events: mpsc::Sender<Event>,
) {
    let interrupt = Interrupt::default();
    let made = tokio::task::spawn_blocking({
        let events = events.clone();
        let interrupt = interrupt.clone();
        move || make(&start, events, &interrupt)
    })
    .await;
    let built = match made {
        Ok(Ok(built)) => built,
        Ok(Err(status)) => {
            tell(&events, boot_failed(&status)).await;
            return;
        }
        Err(e) => {
            tell(
                &events,
                boot_failed(&Status::internal(format!("making the machine panicked: {e}"))),
            )
            .await;
            return;
        }
    };
    let stop = built.machine.stop_handle();
    interrupt.set(stop.clone());
    let started = Started {
        cpu_fingerprint: built.cpu_fingerprint.clone(),
        restored_spec: built.restored_spec.clone(),
    };
    let vsock_server = built.vsock_server;
    let (cmd_tx, cmd_rx) = std_mpsc::channel::<Command>();
    let (ended_tx, mut ended_rx) = oneshot::channel();
    let run_events = events.clone();
    let spawned = std::thread::Builder::new()
        .name("machined-vm-run".into())
        .stack_size(THREAD_STACK)
        .spawn(move || {
            let outcome = run_thread(
                built.machine,
                built.backend,
                built.paused,
                built.read_only_tags,
                cmd_rx,
                run_events,
            );
            let _ = ended_tx.send(outcome);
        });
    if let Err(e) = spawned {
        vsock_server.stop();
        tell(
            &events,
            boot_failed(&Status::resource_exhausted(format!("a machine's run thread: {e}"))),
        )
        .await;
        return;
    }
    tell(&events, event::Kind::Started(Box::new(started))).await;
    let mut reading = true;
    let how = loop {
        tokio::select! {
            how = &mut ended_rx => break how.unwrap_or_else(|_| ended(How::Failed, "the machine's run thread panicked")),
            frame = wire::read::<_, Command>(from), if reading => {
                match frame {
                    Ok(Some(cmd)) => {
                        let is_stop = matches!(cmd.kind, Some(command::Kind::Stop(_)));
                        let _ = cmd_tx.send(cmd);
                        stop.stop();
                        if is_stop {
                            reading = false;
                        }
                    }
                    // machined gone or socket broken: stop the machine cleanly.
                    Ok(None) | Err(_) => {
                        reading = false;
                        let _ = cmd_tx.send(Command { id: 0, kind: Some(command::Kind::Stop(wire::Empty {})) });
                        stop.stop();
                    }
                }
            }
        }
    };
    vsock_server.stop();
    tell(&events, how).await;
}

/// Makes or restores the machine and serves its vsock socket.
fn make(
    start: &wire::Start,
    events: mpsc::Sender<Event>,
    interrupt: &Interrupt,
) -> Result<Built, Status> {
    if let Some(restore) = &start.restore {
        return make_restore(start, restore, events, interrupt);
    }
    let spec =
        start.spec.clone().ok_or_else(|| Status::invalid_argument("a start names its machine"))?;
    let mut plan = checks::plan(Path::new(&start.images), &spec)?;
    if !start.cladefs_socket.is_empty() {
        plan.config.extent_daemon = Some(Arc::new(ExtentDaemon::at_socket(&start.cladefs_socket)));
    }
    let read_only_tags: Vec<String> =
        spec.extra_disks.iter().filter(|d| d.read_only).map(|d| d.tag.clone()).collect();
    let backend = if spec.memory_backend_socket.is_empty() {
        None
    } else {
        let wake = interrupt.clone();
        let b = MemoryBackend::connect(
            Path::new(&spec.memory_backend_socket),
            plan.config.mem_size,
            move || wake.interrupt(),
        )
        .map_err(|e| Status::failed_precondition(format!("connecting memory backend: {e}")))?;
        Some(b)
    };
    let mut machine = match &backend {
        Some(b) => Machine::boot_linux_onto(plan.config, &plan.boot, b.ram().clone()),
        None => Machine::boot_linux(plan.config, &plan.boot),
    }
    .map_err(errors::status)?;
    machine.set_console(Console(events));
    let cpu_fingerprint = machine.cpu_fingerprint().to_owned();
    let vsock =
        machine.vsock().ok_or_else(|| Status::internal("a machine booting Linux has a vsock"))?;
    let vsock_server =
        vsock::Server::start(PathBuf::from(&start.vsock_socket), &vsock, &spec.vsock_listen_ports)
            .map_err(|e| Status::internal(format!("the machine's vsock socket: {e}")))?;
    Ok(Built {
        machine,
        vsock_server,
        backend,
        paused: false,
        cpu_fingerprint,
        read_only_tags,
        restored_spec: None,
    })
}

fn check_regular_nonblock(label: &str, path: &Path) -> Result<(), Status> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| Status::failed_precondition(format!("{label} {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| Status::failed_precondition(format!("{label} {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(Status::invalid_argument(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    Ok(())
}

fn make_restore(
    start: &wire::Start,
    restore: &wire::Restore,
    events: mpsc::Sender<Event>,
    interrupt: &Interrupt,
) -> Result<Built, Status> {
    let snapshot_path = checks::host_path("snapshot_path", &restore.snapshot_path)?;
    let memory_path = checks::optional_host_path("memory_path", &restore.memory_path)?;
    let backend_sock =
        checks::optional_host_path("memory_backend_socket", &restore.memory_backend_socket)?;
    checks::vsock_ports(&restore.vsock_listen_ports)?;
    check_regular_nonblock("snapshot_path", &snapshot_path)?;
    if let Some(ref mem) = memory_path {
        check_regular_nonblock("memory_path", mem)?;
    }
    let snapshot = match (&memory_path, &backend_sock) {
        (Some(mem), None) => Snapshot::open_split(&snapshot_path, mem),
        (None, Some(_)) => Snapshot::open_without_ram(&snapshot_path),
        (None, None) => {
            return Err(Status::invalid_argument(
                "RestoreMachine requires either memory_path or memory_backend_socket",
            ));
        }
        (Some(_), Some(_)) => {
            return Err(Status::invalid_argument(
                "RestoreMachine: set memory_path or memory_backend_socket, not both",
            ));
        }
    }
    .map_err(errors::status)?;

    let mut config = snapshot.config();
    config.serial_capture_limit = 0;
    if !start.cladefs_socket.is_empty() {
        config.extent_daemon = Some(Arc::new(ExtentDaemon::at_socket(&start.cladefs_socket)));
    }

    let snap_meta = wire::MacSnapshotMeta::decode_caller_data(snapshot.caller_data())?;

    // Validate imported snapshot device topology and bind host resources strictly from the
    // trusted RestoreMachineRequest before opening any devices (review 541 #3506).
    let (root_cell, root_dax_window_bytes, restored_extra_disks) =
        checks::validate_restored_config(
            &mut config,
            restore.root.as_ref(),
            &restore.extra_disks,
            &snap_meta.read_only_tags,
        )?;
    let read_only_tags: Vec<String> =
        restored_extra_disks.iter().filter(|d| d.read_only).map(|d| d.tag.clone()).collect();

    if let Some(net) = &restore.network {
        config.network = Some(checks::network(net)?);
    }

    let (vcpus, mem_size, balloon) = (config.vcpus, config.mem_size as u64, config.balloon);
    // When restoring suspended (`!restore.resume`), park virtio devices inside `Machine::restore*`
    // BEFORE queues activate, BEFORE `vsock::Server::start`, and BEFORE `Started` is reported
    // (review 541 #3507, review 550 #3560).
    let (machine, backend) = match backend_sock {
        Some(sock) => {
            let wake = interrupt.clone();
            let b = MemoryBackend::connect(&sock, config.mem_size, move || wake.interrupt())
                .map_err(|e| {
                    Status::failed_precondition(format!("connecting memory backend: {e}"))
                })?;
            let m = if restore.resume {
                Machine::restore_onto(&snapshot, config, b.ram().clone())
            } else {
                Machine::restore_onto_paused(&snapshot, config, b.ram().clone())
            }
            .map_err(errors::status)?;
            (m, Some(b))
        }
        None => {
            let m = if restore.resume {
                Machine::restore(&snapshot, config)
            } else {
                Machine::restore_paused(&snapshot, config)
            }
            .map_err(errors::status)?;
            (m, None)
        }
    };
    let mut machine = machine;
    machine.set_console(Console(events));
    let cpu_fingerprint = machine.cpu_fingerprint().to_owned();
    let vsock =
        machine.vsock().ok_or_else(|| Status::internal("a restored machine has a vsock"))?;
    let vsock_server = vsock::Server::start(
        PathBuf::from(&start.vsock_socket),
        &vsock,
        &restore.vsock_listen_ports,
    )
    .map_err(|e| Status::internal(format!("the machine's vsock socket: {e}")))?;

    let restored_spec = proto::MachineSpec {
        vcpus,
        memory_bytes: mem_size,
        boot: None,
        network: restore.network.clone(),
        root: root_cell,
        vsock_listen_ports: restore.vsock_listen_ports.clone(),
        labels: Default::default(),
        root_dax_window_bytes,
        balloon,
        nested_virtualization: false,
        memory_backend_socket: restore.memory_backend_socket.clone(),
        cpu_template: String::new(),
        extra_disks: restored_extra_disks,
    };
    Ok(Built {
        machine,
        vsock_server,
        backend,
        paused: !restore.resume,
        cpu_fingerprint,
        read_only_tags,
        restored_spec: Some(restored_spec),
    })
}

/// The run thread: runs the machine and serves commands between runs until stopped or the guest
/// exits.
fn run_thread(
    mut machine: Machine,
    mut backend: Option<MemoryBackend>,
    mut paused: bool,
    read_only_tags: Vec<String>,
    cmd_rx: std_mpsc::Receiver<Command>,
    events: mpsc::Sender<Event>,
) -> event::Kind {
    // When restored suspended (`paused == true`), `make_restore` already parked the virtio device
    // thread synchronously via `Machine::restore*_paused` before `Started` was emitted (review 550
    // #3560).
    let mut released = false;
    let how = loop {
        if backend.as_ref().is_some_and(MemoryBackend::is_lost) {
            break ended(How::Failed, "the memory backend went");
        }
        if !paused {
            match machine.run() {
                Ok(ExitReason::Stopped) => {}
                Ok(ExitReason::Poweroff) => break ended(How::Poweroff, ""),
                Ok(ExitReason::Reset) => break ended(How::Reset, ""),
                Ok(ExitReason::Shutdown) => break ended(How::Shutdown, ""),
                Ok(other) => break ended(How::Failed, format!("{other:?}")),
                Err(e) => break ended(How::Failed, e.to_string()),
            }
            if backend.as_ref().is_some_and(MemoryBackend::is_lost) {
                break ended(How::Failed, "the memory backend went");
            }
        }
        let cmd = match paused {
            true if backend.is_some() => match cmd_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(cmd) => cmd,
                Err(std_mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std_mpsc::RecvTimeoutError::Disconnected) => break ended(How::Stopped, ""),
            },
            true => match cmd_rx.recv() {
                Ok(cmd) => cmd,
                Err(_) => break ended(How::Stopped, ""),
            },
            false => match cmd_rx.try_recv() {
                Ok(cmd) => cmd,
                Err(std_mpsc::TryRecvError::Empty) => continue,
                Err(std_mpsc::TryRecvError::Disconnected) => break ended(How::Stopped, ""),
            },
        };
        let Some(kind) = cmd.kind else {
            continue;
        };
        match kind {
            command::Kind::Stop(_) => {
                if cmd.id != 0 {
                    let _ = events.blocking_send(Event { kind: Some(reply_ok(cmd.id, None)) });
                }
                break ended(How::Stopped, "");
            }
            command::Kind::Pause(_) => {
                machine.pause_devices();
                paused = true;
                let _ = events.blocking_send(Event { kind: Some(reply_ok(cmd.id, None)) });
            }
            command::Kind::Resume(_) => {
                let rep = if backend.as_ref().is_some_and(MemoryBackend::is_lost) {
                    reply_err(cmd.id, &Status::failed_precondition("the memory backend went"))
                } else if released {
                    reply_err(
                        cmd.id,
                        &Status::failed_precondition(
                            "machine cells are released: call ReopenMachineCells before ResumeMachine",
                        ),
                    )
                } else {
                    machine.resume_devices();
                    paused = false;
                    reply_ok(cmd.id, None)
                };
                let _ = events.blocking_send(Event { kind: Some(rep) });
            }
            command::Kind::ReleaseCells(_) => {
                let rep = if !paused {
                    reply_err(
                        cmd.id,
                        &Status::failed_precondition("machine must be paused to release its cells"),
                    )
                } else {
                    match machine.release_extent_cells() {
                        Ok(()) => {
                            released = true;
                            reply_ok(cmd.id, None)
                        }
                        Err(e) => {
                            // Earlier extent devices may already have been released before `e`
                            // occurred; attempt idempotent rollback and keep `released = true`
                            // if rollback fails so `ResumeMachine` cannot resume with half-open
                            // cells (review 593 #3781).
                            released = true;
                            if machine.reopen_extent_cells().is_ok() {
                                released = false;
                            }
                            reply_err(cmd.id, &errors::status(e))
                        }
                    }
                };
                let _ = events.blocking_send(Event { kind: Some(rep) });
            }
            command::Kind::ReopenCells(_) => {
                let rep = if !paused {
                    reply_err(
                        cmd.id,
                        &Status::failed_precondition("machine must be paused to reopen its cells"),
                    )
                } else {
                    match machine.reopen_extent_cells() {
                        Ok(()) => {
                            released = false;
                            reply_ok(cmd.id, None)
                        }
                        Err(e) => reply_err(cmd.id, &errors::status(e)),
                    }
                };
                let _ = events.blocking_send(Event { kind: Some(rep) });
            }
            command::Kind::Snapshot(snap) => {
                let rep = if !paused {
                    reply_err(
                        cmd.id,
                        &Status::failed_precondition("machine must be paused to snapshot it"),
                    )
                } else {
                    match take_snapshot(&mut machine, &mut backend, &read_only_tags, &snap) {
                        Ok(res) => reply_ok(cmd.id, Some(res)),
                        Err(status) => reply_err(cmd.id, &status),
                    }
                };
                let _ = events.blocking_send(Event { kind: Some(rep) });
            }
        }
    };
    drop(machine);
    drop(backend);
    how
}

fn take_snapshot(
    machine: &mut Machine,
    backend: &mut Option<MemoryBackend>,
    read_only_tags: &[String],
    cmd: &SnapshotCmd,
) -> Result<SnapshotReply, Status> {
    use prost::Message as _;
    let snapshot_path = checks::host_path("snapshot_path", &cmd.snapshot_path)?;
    let memory_path = checks::optional_host_path("memory_path", &cmd.memory_path)?;
    match (&memory_path, backend.as_ref()) {
        (Some(_), Some(_)) => {
            return Err(Status::invalid_argument(
                "machine uses memory_backend_socket; omit memory_path to persist into the memory cell",
            ));
        }
        (None, None) => {
            return Err(Status::invalid_argument(
                "machine has no memory_backend_socket; set memory_path for a split snapshot",
            ));
        }
        _ => {}
    }
    let ram = match &memory_path {
        Some(path) => SnapshotRam::File(path),
        None => SnapshotRam::Kept,
    };
    let caller_data = if read_only_tags.is_empty() {
        Vec::new()
    } else {
        wire::MacSnapshotMeta { read_only_tags: read_only_tags.to_vec() }.encode_to_vec()
    };
    let options =
        SnapshotOptions { ram, for_migration: cmd.for_migration, caller_data: &caller_data };
    let persisted = machine
        .snapshot_quiesced(&snapshot_path, &options, |quiesced| match backend.as_mut() {
            Some(b) => b.persist(quiesced).map(Some),
            None => Ok(None),
        })
        .map_err(errors::status)?;
    if let Some(vsock) = machine.vsock() {
        vsock.reset_connections();
    }
    let (memory_tenant, memory_cell, memory_version, memory_ephemeral) = match persisted {
        Some(p) => (p.tenant, p.cell, p.version, p.ephemeral),
        None => (0, 0, 0, false),
    };
    Ok(SnapshotReply {
        memory_tenant,
        memory_cell,
        memory_version,
        memory_ephemeral,
        cpu_fingerprint: machine.cpu_fingerprint().to_owned(),
    })
}
