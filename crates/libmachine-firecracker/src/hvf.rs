// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The VMM itself (see the crate's docs).

use std::io::{BufRead, BufReader, Read as _, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

use libmachine::vsock_unix::{GuestPorts, Server};
use libmachine::{
    Disk, Error, ExitReason, ExtentCache, ExtentCell, ExtentDaemon, ExtentStore, LinuxBoot,
    Machine, MachineConfig, Snapshot, SnapshotOptions, SnapshotRam, StopHandle,
};
use serde_json::{Value, json};

use crate::backend::BackendMemory;

/// Firecracker's exit code once its extent daemon goes (`FcExitCode::CladefsdLost`).
const CLADEFSD_LOST: i32 = 158;
/// Firecracker's exit code once a guest's access to a DAX window is refused for good
/// (`FcExitCode::AccessRefused`): a page nothing maps there, or a store past `private_max`.
const ACCESS_REFUSED: i32 = 159;

/// What its command line says.
#[derive(Debug, Default)]
struct Args {
    config: Option<PathBuf>,
    api: Option<PathBuf>,
    log: Option<PathBuf>,
}

impl Args {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut parsed = Self::default();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{arg} takes a value"));
            match arg.as_str() {
                "--config-file" => parsed.config = Some(value()?.into()),
                "--api-sock" => parsed.api = Some(value()?.into()),
                "--log-path" => parsed.log = Some(value()?.into()),
                // Every device is PCI here, and macOS has no seccomp; the level, Firecracker's
                // filter of its own log, says nothing of what this logs, which is little.
                "--enable-pci" | "--no-api" => {}
                "--level" | "--seccomp-filter" | "--id" => drop(value()?),
                other => return Err(format!("libmachine-firecracker takes no {other}")),
            }
        }
        Ok(parsed)
    }
}

/// Where what it says goes: standard error, and its log file, if it has one.
#[derive(Clone)]
struct Log(Arc<Mutex<Option<std::fs::File>>>);

impl Log {
    fn open(path: Option<&Path>) -> Self {
        let file = path
            .and_then(|path| std::fs::OpenOptions::new().create(true).append(true).open(path).ok());
        Self(Arc::new(Mutex::new(file)))
    }

    fn say(&self, what: &str) {
        eprintln!("libmachine-firecracker: {what}");
        if let Some(file) = self.0.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            let _ = writeln!(file, "libmachine-firecracker: {what}");
        }
    }
}

/// The VM a configuration file describes, as libmachine makes it.
struct Plan {
    config: MachineConfig,
    boot: LinuxBoot,
    vsock: Option<PathBuf>,
    cladefsd_socket: Option<String>,
    /// cladefsd's memory backend's socket, if its memory is the backend's (board 15017).
    memory_backend: Option<PathBuf>,
}

pub(crate) fn main() -> i32 {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("libmachine-firecracker: {e}");
            return 1;
        }
    };
    let log = Log::open(args.log.as_deref());
    match run(&args, &log) {
        Ok(code) => code,
        Err(Ending::DaemonLost(why)) => {
            log.say(&why);
            CLADEFSD_LOST
        }
        Err(Ending::Failed(why)) => {
            log.say(&why);
            1
        }
    }
}

/// Why the VMM ends short of its guest, which its log says: its extent daemon gone, which it
/// exits [`CLADEFSD_LOST`] for, as Firecracker does, at boot too, its cell opening as the daemon
/// went (TASK-232); or anything else, 1.
enum Ending {
    DaemonLost(String),
    Failed(String),
}

impl From<String> for Ending {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

impl From<&str> for Ending {
    fn from(why: &str) -> Self {
        Self::Failed(why.to_owned())
    }
}

/// The ending of a machine's call that failed with `e`, doing `what`.
fn ending(what: &str, e: Error) -> Ending {
    match e {
        Error::ExtentDaemonLost(_) => Ending::DaemonLost(format!("{what}: {e}")),
        e => Ending::Failed(format!("{what}: {e}")),
    }
}

/// What the API asks of the VMM, which its main thread does, between the machine's runs.
enum Action {
    /// `PATCH /vm`: paused, or resumed.
    Vm { paused: bool },
    /// `PUT /snapshot/create`.
    Create(Create),
    /// `PUT /snapshot/load`, in a process that has no microVM yet.
    Load(Load),
    /// `PATCH /balloon`: the balloon's target.
    Balloon { amount_mib: u64 },
    /// cladefs's `PATCH /cladefs/extents`: the extent store devices' cells let go of
    /// (`Released`), for a live migration's hand-over, or taken back (`Open`), the migration
    /// aborted.
    Extents { released: bool },
}

/// A snapshot: its state at `snapshot`, the guest's memory where `memory` says.
struct Create {
    snapshot: PathBuf,
    memory: MemoryTo,
    /// cladefs's `for_migration`: the extent store devices' cells handed over whole.
    for_migration: bool,
}

/// Where a snapshot's memory goes.
enum MemoryTo {
    /// All of it, as Firecracker's memory file holds it (libmachine's RAM file of its own).
    File(PathBuf),
    /// What the guest wrote since the last snapshot, at its offsets in a sparse file of the
    /// memory's size, as Firecracker's `Diff` snapshot writes it.
    Diff(PathBuf),
    /// Persisted by its memory backend (`Mappings`, board 15017), as no memory file is named.
    Backend,
}

/// A snapshot to load, as `PUT /snapshot/load` says.
struct Load {
    snapshot: PathBuf,
    memory: MemoryFrom,
    resume: bool,
    /// Where the vsock is served: the snapshot's, unless overridden.
    vsock: Option<PathBuf>,
    /// cladefs's `cladefs_overrides`: the cell each extent store device opens.
    overrides: Vec<Override>,
}

/// Where a loaded snapshot's memory is.
enum MemoryFrom {
    /// A memory file, mapped privately.
    File(PathBuf),
    /// cladefsd's memory backend listening at the path (`Mappings`, board 15017).
    Backend(PathBuf),
}

/// An extent store device's cell in the loaded machine, and its daemon's socket.
struct Override {
    id: String,
    path_on_host: Option<String>,
    cladefsd_socket: Option<String>,
}

/// A request of the API's, and where its answer goes: a body, a 200's, or none, a 204; an error
/// a 400's fault message.
struct Request {
    action: Action,
    reply: mpsc::Sender<Answer>,
}

/// What a request is answered.
type Answer = Result<Option<Value>, String>;

/// What stops the machine's run, for a request to be served: the running machine's.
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

/// What libmachine-firecracker keeps in its snapshots besides libmachine's machine (as the
/// snapshot's caller data), which a load uses unless it says otherwise: as Firecracker's vmstate
/// keeps its devices' host sides.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Kept {
    /// The vsock's `uds_path`.
    vsock: Option<PathBuf>,
    /// The extent store devices' daemon's socket.
    cladefsd_socket: Option<String>,
}

/// The VMM's microVM: its machine, and what serves it. The machine goes first, its VM with it,
/// then its memory backend, if any.
struct Vmm {
    machine: Machine,
    kept: Kept,
    _vsock: Option<Server>,
    paused: bool,
    /// Its memory as cladefsd's memory backend serves it, if it does (board 15017).
    backend: Option<BackendMemory>,
    /// Whether its extent store devices' cells are let go of: it stays paused until they are
    /// taken back.
    released: bool,
}

fn run(args: &Args, log: &Log) -> Result<i32, Ending> {
    let (requests, rx) = mpsc::channel();
    let interrupt = Interrupt::default();
    if let Some(path) = &args.api {
        serve_api(path, log.clone(), requests, interrupt.clone())?;
    }
    let vmm = match &args.config {
        Some(config) => Vmm::boot(config, &interrupt)?,
        None if args.api.is_some() => Vmm::await_load(&rx, &interrupt)?,
        None => return Err("neither --config-file nor --api-sock: nothing to run".into()),
    };
    vmm.serve(&rx, &interrupt, log)
}

/// Serves the vsock of `machine` at `path` in Firecracker's protocol.
fn serve_vsock(machine: &Machine, path: &Path) -> Result<Server, String> {
    let vsock = machine.vsock().ok_or("the machine has no vsock")?;
    // A socket left by an earlier VMM at the path is no one's now.
    let _ = std::fs::remove_file(path);
    let listener =
        UnixListener::bind(path).map_err(|e| format!("binding {}: {e}", path.display()))?;
    Server::start(listener, path.to_owned(), &vsock, GuestPorts::Any)
        .map_err(|e| format!("serving the vsock at {}: {e}", path.display()))
}

impl Vmm {
    /// Boots the microVM the configuration file at `path` describes.
    fn boot(path: &Path, interrupt: &Interrupt) -> Result<Self, Ending> {
        let text = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        let config: Value =
            serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let plan = plan(&config)?;
        let backend = (plan.memory_backend.as_deref())
            .map(|path| {
                let wake = interrupt.clone();
                BackendMemory::connect(path, plan.config.mem_size, move || wake.interrupt())
            })
            .transpose()?;
        let machine = match &backend {
            Some(backend) => {
                Machine::boot_linux_onto(plan.config, &plan.boot, backend.ram().clone())
            }
            None => Machine::boot_linux(plan.config, &plan.boot),
        }
        .map_err(|e| ending("booting", e))?;
        let kept = Kept { vsock: plan.vsock, cladefsd_socket: plan.cladefsd_socket };
        Ok(Self::serving(machine, kept, false, backend)?)
    }

    /// The microVM around `machine`: its console on standard output (a file, as the tests give
    /// it), its vsock served, paused if `paused`, its memory served by `backend` if given.
    fn serving(
        mut machine: Machine,
        kept: Kept,
        paused: bool,
        backend: Option<BackendMemory>,
    ) -> Result<Self, String> {
        machine.set_console(std::io::stdout());
        let vsock = kept.vsock.as_deref().map(|path| serve_vsock(&machine, path)).transpose()?;
        Ok(Self { machine, kept, _vsock: vsock, paused, backend, released: false })
    }

    /// Waits for the API's `PUT /snapshot/load`, refusing every other request meanwhile, and
    /// loads the snapshot it names. A load that fails is refused, and the next awaited; one that
    /// failed as the extent daemon went ends the VMM, as Firecracker's does.
    fn await_load(rx: &mpsc::Receiver<Request>, interrupt: &Interrupt) -> Result<Self, Ending> {
        loop {
            let request = rx.recv().map_err(|_| "the API went before a snapshot was loaded")?;
            let Action::Load(load) = request.action else {
                let _ = request.reply.send(Err("no microVM yet: load a snapshot first".into()));
                continue;
            };
            match Self::load(load, interrupt) {
                Ok(vmm) => {
                    // Its requester's answer: the API thread waits for it.
                    let _ = request.reply.send(Ok(None));
                    return Ok(vmm);
                }
                Err(Ending::DaemonLost(why)) => {
                    let _ = request.reply.send(Err(why.clone()));
                    return Err(Ending::DaemonLost(why));
                }
                Err(Ending::Failed(why)) => {
                    let _ = request.reply.send(Err(why));
                }
            }
        }
    }

    /// The microVM `load`'s snapshot holds, its extent store devices on the cells and daemon it
    /// says, its vsock at its own path or the snapshot's.
    fn load(load: Load, interrupt: &Interrupt) -> Result<Self, Ending> {
        let snapshot = match &load.memory {
            MemoryFrom::File(memory) => Snapshot::open_split(&load.snapshot, memory),
            MemoryFrom::Backend(_) => Snapshot::open_without_ram(&load.snapshot),
        }
        .map_err(|e| format!("opening the snapshot: {e}"))?;
        let mut kept: Kept = serde_json::from_slice(snapshot.caller_data()).map_err(|e| {
            format!("{} is no snapshot of libmachine-firecracker's: {e}", load.snapshot.display())
        })?;
        let mut config = snapshot.config();
        // Resolve the final post-override socket per device (applying repeated overrides in order,
        // matching Firecracker) so multi-device snapshots can move all devices onto one new daemon
        // socket while still rejecting genuine mixed-daemon configurations (board 15190, review
        // 282 findings 1625 & 1626).
        let mut device_sockets: std::collections::HashMap<String, Option<String>> = config
            .extent_stores
            .iter()
            .map(|store| (store.id.clone(), kept.cladefsd_socket.clone()))
            .collect();
        for o in &load.overrides {
            let store = (config.extent_stores.iter_mut())
                .find(|store| store.id == o.id)
                .ok_or_else(|| format!("the snapshot has no extent store device {:?}", o.id))?;
            if let Some(path) = &o.path_on_host {
                store.cell = ExtentCell::from_path_on_host(path);
            }
            if let Some(socket) = &o.cladefsd_socket {
                *device_sockets.get_mut(&o.id).expect("device tracked above") =
                    Some(socket.clone());
            }
        }
        if !config.extent_stores.is_empty() {
            let mut target_socket: Option<String> = None;
            for store in &config.extent_stores {
                if let Some(socket) = device_sockets.get(&store.id).and_then(|s| s.as_ref()) {
                    match &target_socket {
                        Some(first) if first != socket => {
                            return Err(format!(
                                "extent devices on two daemons ({first}, {socket}) aren't supported"
                            )
                            .into());
                        }
                        None => target_socket = Some(socket.clone()),
                        Some(_) => {}
                    }
                }
            }
            let socket = target_socket.ok_or("the snapshot names no daemon")?;
            kept.cladefsd_socket = Some(socket.clone());
            config.extent_daemon = Some(Arc::new(ExtentDaemon::at_socket(socket)));
        }
        if let Some(vsock) = load.vsock {
            kept.vsock = Some(vsock);
        }
        let (machine, backend) = match load.memory {
            MemoryFrom::File(_) => (Machine::restore(&snapshot, config), None),
            MemoryFrom::Backend(path) => {
                let wake = interrupt.clone();
                let backend =
                    BackendMemory::connect(&path, config.mem_size, move || wake.interrupt())?;
                let machine = Machine::restore_onto(&snapshot, config, backend.ram().clone());
                (machine, Some(backend))
            }
        };
        let machine = machine.map_err(|e| ending("loading the snapshot", e))?;
        Ok(Self::serving(machine, kept, !load.resume, backend)?)
    }

    fn backend_lost(&self) -> bool {
        self.backend.as_ref().is_some_and(BackendMemory::is_lost)
    }

    /// Runs the microVM, serving the API's requests between its runs, until it ends: 0 once
    /// its guest resets or powers off, 158 once its extent daemon goes, 159 once a guest's access
    /// to a DAX window is refused for good.
    fn serve(
        mut self,
        rx: &mpsc::Receiver<Request>,
        interrupt: &Interrupt,
        log: &Log,
    ) -> Result<i32, Ending> {
        interrupt.set(self.machine.stop_handle());
        loop {
            if self.backend_lost() {
                log.say("the memory backend went");
                return Ok(CLADEFSD_LOST);
            }
            if !self.paused {
                // A request or backend loss ends the run (`Interrupt`), and is handled below.
                match self.machine.run() {
                    Ok(ExitReason::Stopped) => {}
                    Ok(ExitReason::Reset | ExitReason::Poweroff) => return Ok(0),
                    Err(Error::ExtentStore(why)) => {
                        log.say(&format!("the extent store device stopped the machine: {why}"));
                        return Ok(CLADEFSD_LOST);
                    }
                    Err(e @ Error::ExtentDaemonLost(_)) => return Err(ending("running", e)),
                    Err(Error::AccessRefused(why)) => {
                        log.say(&format!("the extent store device stopped the machine: {why}"));
                        return Ok(ACCESS_REFUSED);
                    }
                    Ok(other) => return Err(format!("the machine stopped: {other:?}").into()),
                    Err(e) => return Err(format!("the machine failed: {e}").into()),
                }
                if self.backend_lost() {
                    log.say("the memory backend went");
                    return Ok(CLADEFSD_LOST);
                }
            }
            let request = match self.paused {
                true if self.backend.is_some() => {
                    match rx.recv_timeout(std::time::Duration::from_millis(100)) {
                        Ok(request) => request,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err("the API went with the microVM paused".into());
                        }
                    }
                }
                true => rx.recv().map_err(|_| "the API went with the microVM paused")?,
                false => match rx.try_recv() {
                    Ok(request) => request,
                    // A stop with nothing asked: one left from a request served while paused.
                    Err(_) => continue,
                },
            };
            let outcome = self.handle(request.action);
            // Its requester's answer: the API thread waits for it.
            let _ = request.reply.send(outcome);
            if self.backend_lost() {
                log.say("the memory backend went");
                return Ok(CLADEFSD_LOST);
            }
        }
    }

    fn handle(&mut self, action: Action) -> Answer {
        match action {
            Action::Vm { paused: false } if self.backend_lost() => {
                Err("the memory backend went".into())
            }
            Action::Vm { paused: false } if self.released => {
                Err("the extent store devices' cells are released: open them first (PATCH \
                 /cladefs/extents)"
                    .into())
            }
            Action::Vm { paused } => {
                self.paused = paused;
                Ok(None)
            }
            Action::Extents { .. } if !self.paused => {
                Err("the microVM must be paused to release or open its cells".into())
            }
            Action::Extents { released: true } => {
                self.machine
                    .release_extent_cells()
                    .map_err(|e| format!("releasing the extent store devices' cells: {e}"))?;
                self.released = true;
                Ok(None)
            }
            Action::Extents { released: false } => {
                self.machine
                    .reopen_extent_cells()
                    .map_err(|e| format!("opening the extent store devices' cells: {e}"))?;
                self.released = false;
                Ok(None)
            }
            Action::Create(create) => {
                if !self.paused {
                    return Err("the microVM must be paused to snapshot it".into());
                }
                self.create(create)
            }
            Action::Load(_) => {
                Err("a microVM runs already: load a snapshot in a new process".into())
            }
            Action::Balloon { amount_mib } => {
                let balloon = self.machine.balloon().ok_or("the microVM has no balloon")?;
                balloon.set_target(amount_mib << 20);
                Ok(None)
            }
        }
    }

    /// Takes the snapshot `create` asks for of the paused microVM: its state, then its memory
    /// where it says. A memory cell's answered as Firecracker answers it, with the cell and its
    /// version.
    fn create(&mut self, create: Create) -> Answer {
        // What the memory asks is checked before anything is written.
        match (&create.memory, &self.backend) {
            (MemoryTo::Diff(_), None) => {
                return Err(format!(
                    "Diff snapshots require a Mappings memory backend: {MEMORY_BACKEND_ONLY}"
                ));
            }
            (MemoryTo::Backend, None) => {
                return Err(
                    "a snapshot of a microVM with no memory backend must name mem_file_path".into(),
                );
            }
            (MemoryTo::File(_) | MemoryTo::Diff(_) | MemoryTo::Backend, _) => {}
        }
        let ram = match &create.memory {
            MemoryTo::File(path) => SnapshotRam::File(path),
            MemoryTo::Diff(_) | MemoryTo::Backend => SnapshotRam::Kept,
        };
        let kept = serde_json::to_vec(&self.kept).map_err(|e| e.to_string())?;
        let options =
            SnapshotOptions { ram, for_migration: create.for_migration, caller_data: &kept };
        let backend = &mut self.backend;
        // The memory as of the state's moment, the devices held meanwhile: none writes it.
        // - `Backend` runs hole-aware `persist` before publishing the state file (`snapshot_quiesced`).
        // - `File` + backend writes Full RAM and hashes the diff baseline under ONE continuous
        //   `GuestRam` read lock (`snapshot_with_locked_ram`; review 370 #2192).
        // - `Diff` writes the diff file under the `GuestRam` read lock before publishing the state
        //   file so a hole or I/O refusal never overwrites an existing state file (review 370 #2191).
        let made = match (&create.memory, backend) {
            (MemoryTo::Backend, Some(backend)) => {
                self.machine.snapshot_quiesced(&create.snapshot, &options, |quiesced| {
                    backend.persist(quiesced).map(Some)
                })
            }
            (MemoryTo::File(_), None) => {
                self.machine.snapshot_with(&create.snapshot, &options).map(|()| None)
            }
            (MemoryTo::File(_), Some(backend)) => {
                let digests = self.machine.snapshot_with_locked_ram(
                    &create.snapshot,
                    &options,
                    || backend.given_back(),
                    |locked, given_back| Ok(backend.snapshotted_locked(locked, &given_back)),
                );
                digests.map(|d| {
                    backend.commit_digests(d);
                    None
                })
            }
            (MemoryTo::Diff(path), Some(backend)) => {
                let digests = self.machine.snapshot_with_paired_ram(
                    &create.snapshot,
                    path,
                    &options,
                    || backend.given_back(),
                    |locked, given_back, diff_file| {
                        backend.write_diff_into_file_locked(locked, &given_back, diff_file)
                    },
                );
                digests.map(|d| {
                    backend.commit_digests(d);
                    None
                })
            }
            (MemoryTo::Diff(_) | MemoryTo::Backend, None) => unreachable!("checked above"),
        };
        let made = made.map_err(|e| format!("creating the snapshot: {e}"))?;
        // As Firecracker's: the vsock's connections reset, its host ends closed at once, the
        // guest told as it runs again (a transport reset), as a restore of the snapshot is.
        if let Some(vsock) = self.machine.vsock() {
            vsock.reset_connections();
        }
        Ok(made)
    }
}

/// The VM `config`, Firecracker's configuration, describes.
fn plan(config: &Value) -> Result<Plan, String> {
    let object = config.as_object().ok_or("the configuration is not a JSON object")?;
    for key in object.keys() {
        let known = [
            "boot-source",
            "machine-config",
            "drives",
            "cladefs",
            "vsock",
            "balloon",
            "pmem",
            "logger",
            "metrics",
            "memory-backend",
        ];
        if !known.contains(&key.as_str()) {
            return Err(format!("the configuration's {key:?} isn't supported"));
        }
    }
    let memory_backend = match &config["memory-backend"] {
        Value::Null => None,
        backend => match backend["backend_type"].as_str() {
            Some("Mappings") => Some(string(backend, "backend_path")?.into()),
            other => return Err(format!("no memory backend {other:?} at boot")),
        },
    };
    let mut pmems = Vec::new();
    let mut pmem_window_sizes = std::collections::HashMap::new();
    for device in array(config, "pmem")? {
        if device["root_device"].as_bool().unwrap_or(false) {
            return Err("a pmem root device isn't supported".into());
        }
        if let Some(size_mib) = device["size_mib"].as_u64()
            && device["path_on_host"].is_null()
        {
            let id = string(device, "id")?;
            let bytes = size_mib
                .checked_mul(1 << 20)
                .ok_or_else(|| format!("pmem {id:?} size_mib {size_mib} overflows"))?;
            pmem_window_sizes.insert(id, bytes);
            continue;
        }
        let mut pmem = libmachine::Pmem::new(string(device, "path_on_host")?);
        pmem.read_only = device["read_only"].as_bool().unwrap_or(false);
        pmems.push(pmem);
    }
    let machine = &config["machine-config"];
    let vcpus = number(machine, "vcpu_count")?;
    let mem_mib = number(machine, "mem_size_mib")?;
    let source = &config["boot-source"];
    let kernel = string(source, "kernel_image_path")?;
    let mut cmdline = source["boot_args"].as_str().unwrap_or_default().to_owned();
    let initrd = source["initrd_path"].as_str().map(PathBuf::from);

    // The root disk first, as Firecracker attaches it: /dev/vda.
    let mut drives = array(config, "drives")?.to_vec();
    drives.sort_by_key(|drive| !drive["is_root_device"].as_bool().unwrap_or(false));
    let mut disks = Vec::new();
    for drive in &drives {
        let read_only = drive["is_read_only"].as_bool().unwrap_or(false);
        if drive["is_root_device"].as_bool().unwrap_or(false) {
            cmdline = format!("root=/dev/vda {} {cmdline}", if read_only { "ro" } else { "rw" });
        }
        let mut disk = Disk::new(string(drive, "path_on_host")?);
        disk.read_only = read_only;
        disk.unsafe_flushes = drive["cache_type"].as_str() == Some("Unsafe");
        disk.id = drive["drive_id"].as_str().unwrap_or_default().chars().take(20).collect();
        disks.push(disk);
    }

    let mut daemon: Option<String> = None;
    let mut stores = Vec::new();
    for device in array(config, "cladefs")? {
        let socket = string(device, "cladefsd_socket")?;
        match &daemon {
            Some(served) if *served != socket => {
                return Err(format!(
                    "extent devices on two daemons ({served}, {socket}) aren't supported"
                ));
            }
            _ => daemon = Some(socket),
        }
        let cell = ExtentCell::from_path_on_host(&string(device, "path_on_host")?);
        let mut store = ExtentStore::new(string(device, "tag")?, cell, number(device, "capacity")?);
        if let Some(id) = device["id"].as_str() {
            store.id = id.to_owned();
        }
        store.dax_window_size = device["dax_window_size"]
            .as_u64()
            .or_else(|| pmem_window_sizes.get(&store.id).copied());
        store.dax_private_max_bytes = device["dax_private_max_bytes"].as_u64();
        store.cache = match device["cache_type"].as_str() {
            Some("Unsafe") => ExtentCache::Unsafe,
            _ => ExtentCache::Writeback,
        };
        store.stream_port = device["stream"]["port"].as_u64().and_then(|p| u32::try_from(p).ok());
        store.disk = device["disk"].as_bool().unwrap_or(false);
        stores.push(store);
    }

    let vsock = config["vsock"]["uds_path"].as_str().map(PathBuf::from);
    let daemon_socket = daemon.clone();
    let config = MachineConfig {
        mem_size: usize::try_from(mem_mib << 20).map_err(|e| e.to_string())?,
        vcpus: u32::try_from(vcpus).map_err(|e| e.to_string())?,
        extent_daemon: daemon.map(|socket| Arc::new(ExtentDaemon::at_socket(socket))),
        extent_stores: stores,
        balloon: config.get("balloon").is_some(),
        disks,
        pmems,
        ..Default::default()
    };
    let boot = LinuxBoot { kernel: kernel.into(), initrd, cmdline };
    Ok(Plan { config, boot, vsock, cladefsd_socket: daemon_socket, memory_backend })
}

fn array<'a>(config: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match &config[key] {
        Value::Null => Ok(&[]),
        Value::Array(items) => Ok(items),
        _ => Err(format!("the configuration's {key:?} is not an array")),
    }
}

fn number(object: &Value, key: &str) -> Result<u64, String> {
    object[key].as_u64().ok_or_else(|| format!("no number {key:?} in {object}"))
}

fn string(object: &Value, key: &str) -> Result<String, String> {
    object[key].as_str().map(str::to_owned).ok_or_else(|| format!("no string {key:?} in {object}"))
}

/// Answers Firecracker's API at `path`, on a thread of its own: each request read, made an
/// [`Action`] for the main thread, which `interrupt` stops the machine's run for, and answered as
/// Firecracker answers it (204, or 400 with a fault message). The tests open a connection a
/// request.
fn serve_api(
    path: &Path,
    log: Log,
    requests: mpsc::Sender<Request>,
    interrupt: Interrupt,
) -> Result<(), String> {
    // A socket left by an earlier VMM at the path is no one's now.
    let _ = std::fs::remove_file(path);
    let listener =
        UnixListener::bind(path).map_err(|e| format!("binding {}: {e}", path.display()))?;
    std::thread::Builder::new()
        .name("api".into())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                if let Err(e) = answer(stream, &requests, &interrupt, &log) {
                    log.say(&format!("the API: {e}"));
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Reads one request from `stream`, has it served, and answers it.
fn answer(
    stream: UnixStream,
    requests: &mpsc::Sender<Request>,
    interrupt: &Interrupt,
    log: &Log,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    // A connection closed with no request: a caller seeing whether the API is up.
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut len = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            len = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = Vec::new();
    (&mut reader).take(len as u64).read_to_end(&mut body)?;
    let mut words = line.split_whitespace();
    let (method, path) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
    let outcome = action(method, path, &body).and_then(|action| {
        let (reply, answered) = mpsc::channel();
        requests.send(Request { action, reply }).map_err(|_| "the microVM is gone".to_owned())?;
        interrupt.interrupt();
        answered.recv().map_err(|_| "the microVM went before answering".to_owned())?
    });
    let mut stream = stream;
    match outcome {
        Ok(None) => write!(stream, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"),
        Ok(Some(body)) => {
            let body = body.to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n\
                 {body}",
                body.len()
            )
        }
        Err(why) => {
            log.say(&format!("refused {method} {path}: {why}"));
            let body = json!({ "fault_message": why }).to_string();
            write!(
                stream,
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: \
                 {}\r\n\r\n{body}",
                body.len()
            )
        }
    }
}

/// What `method` on `path` with `body` asks, as Firecracker's API takes it; what this VMM doesn't
/// do is refused, saying why.
fn action(method: &str, path: &str, body: &[u8]) -> Result<Action, String> {
    let body: Value = match body {
        [] => Value::Null,
        body => serde_json::from_slice(body).map_err(|e| format!("the request's body: {e}"))?,
    };
    match (method, path) {
        ("PATCH", "/vm") => match body["state"].as_str() {
            Some("Paused") => Ok(Action::Vm { paused: true }),
            Some("Resumed") => Ok(Action::Vm { paused: false }),
            other => Err(format!("no VM state {other:?}")),
        },
        ("PUT", "/snapshot/create") => {
            let diff = match body["snapshot_type"].as_str().unwrap_or("Full") {
                "Full" => false,
                "Diff" => true,
                other => return Err(format!("no snapshot type {other:?}")),
            };
            let snapshot: PathBuf = string(&body, "snapshot_path")?.into();
            let memory = match &body["mem_file_path"] {
                Value::String(path) => {
                    let mem_path = PathBuf::from(path);
                    if mem_path == snapshot {
                        return Err(
                            "snapshot_path and mem_file_path must name distinct files".into()
                        );
                    }
                    if diff { MemoryTo::Diff(mem_path) } else { MemoryTo::File(mem_path) }
                }
                // Its memory backend's to persist (`Mappings`), as Firecracker's is.
                Value::Null if !diff => MemoryTo::Backend,
                Value::Null => return Err("a Diff snapshot names mem_file_path".into()),
                _ => return Err("mem_file_path must be a string".into()),
            };
            Ok(Action::Create(Create {
                snapshot,
                memory,
                for_migration: body["for_migration"].as_bool().unwrap_or(false),
            }))
        }
        ("PUT", "/snapshot/load") => {
            let memory = match (&body["mem_backend"], &body["mem_file_path"]) {
                (Value::Null, Value::String(path)) => MemoryFrom::File(path.into()),
                (backend, _) => match backend["backend_type"].as_str() {
                    Some("File") => MemoryFrom::File(string(backend, "backend_path")?.into()),
                    Some("Mappings") => {
                        MemoryFrom::Backend(string(backend, "backend_path")?.into())
                    }
                    other => return Err(format!("no memory backend {other:?}")),
                },
            };
            let opt_string = |o: &Value, field: &str| -> Result<Option<String>, String> {
                match &o[field] {
                    Value::Null => Ok(None),
                    Value::String(s) => Ok(Some(s.clone())),
                    _ => Err(format!("expected {field:?} to be a string")),
                }
            };
            let overrides = array(&body, "cladefs_overrides")?
                .iter()
                .map(|o| {
                    Ok(Override {
                        id: string(o, "id")?,
                        path_on_host: opt_string(o, "path_on_host")?,
                        cladefsd_socket: opt_string(o, "cladefsd_socket")?,
                    })
                })
                .collect::<Result<_, String>>()?;
            Ok(Action::Load(Load {
                snapshot: string(&body, "snapshot_path")?.into(),
                memory,
                resume: body["resume_vm"].as_bool().unwrap_or(false),
                vsock: body["vsock_override"]["uds_path"].as_str().map(PathBuf::from),
                overrides,
            }))
        }
        ("PATCH", "/balloon") => Ok(Action::Balloon { amount_mib: number(&body, "amount_mib")? }),
        ("PATCH", "/cladefs/extents") => match body["state"].as_str() {
            Some("Released") => Ok(Action::Extents { released: true }),
            Some("Open") => Ok(Action::Extents { released: false }),
            other => Err(format!("no extent store devices' state {other:?}")),
        },
        _ => Err(format!("{method} {path} isn't supported by libmachine-firecracker")),
    }
}

/// What only a microVM restored from a memory cell has: its window's private pages, which are
/// what its guest wrote, are what a diff snapshot holds.
const MEMORY_BACKEND_ONLY: &str = "anonymous guest RAM tracks no writes on macOS";

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    fn put_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u64(buf: &mut Vec<u8>, v: u64) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_snap_bytes(buf: &mut Vec<u8>, b: &[u8]) {
        put_u32(buf, b.len() as u32);
        buf.extend_from_slice(b);
    }

    fn put_bincode_str(buf: &mut Vec<u8>, s: &str) {
        put_u64(buf, s.len() as u64);
        buf.extend_from_slice(s.as_bytes());
    }

    /// Encodes a minimal valid `virtio_extent::persist::State` v3 payload (fixint bincode).
    fn encode_extent_state_v3(id: &str, tag: &str, path: &str, socket: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        put_u32(&mut buf, 3); // FORMAT v3
        put_bincode_str(&mut buf, id);
        put_bincode_str(&mut buf, tag);
        put_bincode_str(&mut buf, path);
        put_u64(&mut buf, 1 << 20); // capacity
        buf.push(0); // dax_window_size: None
        buf.push(0); // dax_private_max_bytes: None
        put_bincode_str(&mut buf, socket);
        put_u32(&mut buf, 0); // CacheTypeV2::Writeback (variant 0) or Unsafe (1)
        buf.push(0); // window_addr: None
        put_u32(&mut buf, 0); // SnapshotTargetV3::Version
        put_u64(&mut buf, 1); // tenant
        put_u64(&mut buf, 1); // cell
        put_u64(&mut buf, 1); // version
        put_u64(&mut buf, 0); // mappings: []
        buf.push(1); // frozen: true
        buf
    }

    /// Writes a minimal valid v6 `lmsnap` file with two extent-store devices and `caller_data`.
    fn write_two_device_snapshot(path: &Path, old_socket: &str) {
        let mut state = Vec::new();
        put_snap_bytes(&mut state, b"test-cpu"); // cpu_fingerprint
        put_u32(&mut state, 1); // vcpus
        put_u64(&mut state, 16 << 20); // mem_size
        put_u32(&mut state, 0); // layout.regions: []
        state.push(0); // balloon: false
        state.push(0); // network: false (added in v6; board 15595)
        put_u32(&mut state, 0); // disks: []
        put_u32(&mut state, 2); // extent_stores: 2 devices
        put_snap_bytes(&mut state, &encode_extent_state_v3("dev0", "root", "cell:1:1", old_socket));
        state.push(0); // disk: false
        put_snap_bytes(&mut state, &encode_extent_state_v3("dev1", "data", "cell:1:2", old_socket));
        state.push(0); // disk: false
        let kept =
            serde_json::to_vec(&Kept { vsock: None, cladefsd_socket: Some(old_socket.to_owned()) })
                .unwrap();
        put_snap_bytes(&mut state, &kept);

        let mut file = Vec::with_capacity(64 + state.len());
        file.extend_from_slice(b"lmsnap\0\0");
        put_u32(&mut file, libmachine::SNAPSHOT_FORMAT_VERSION);
        put_u32(&mut file, 0);
        put_u64(&mut file, state.len() as u64);
        put_u64(&mut file, 0); // ram_offset = 0 (without RAM)
        file.extend_from_slice(&Sha256::digest(&state));
        file.extend_from_slice(&state);
        std::fs::write(path, file).unwrap();
    }

    /// Restoring a snapshot that has more than one extent-store device onto a new `cladefsd_socket`
    /// (passing that same new socket in every device's `cladefs_overrides`) must succeed past
    /// override validation instead of falsely claiming "extent devices on two daemons" because
    /// `kept.cladefsd_socket` still held the snapshot's old socket.
    #[test]
    fn load_allows_multi_device_socket_override() {
        let dir = tempfile::tempdir().unwrap();
        let snap = dir.path().join("vm.snap");
        write_two_device_snapshot(&snap, "/old/cladefsd.sock");
        let missing_backend = dir.path().join("missing-backend.sock");

        let new_sock = "/new/cladefsd.sock".to_owned();
        let load = Load {
            snapshot: snap.clone(),
            memory: MemoryFrom::Backend(missing_backend.clone()),
            resume: false,
            vsock: None,
            overrides: vec![
                Override {
                    id: "dev0".into(),
                    path_on_host: Some("cell:1:10".into()),
                    cladefsd_socket: Some("/intermediate/cladefsd.sock".into()),
                },
                // Repeated override on the same device: final socket matches dev1 (review 282
                // finding 1625).
                Override {
                    id: "dev0".into(),
                    path_on_host: None,
                    cladefsd_socket: Some(new_sock.clone()),
                },
                // Socket-only override with `path_on_host: None` (review 282 finding 1626).
                Override {
                    id: "dev1".into(),
                    path_on_host: None,
                    cladefsd_socket: Some(new_sock.clone()),
                },
            ],
        };
        let err = match Vmm::load(load, &Interrupt(Arc::default())) {
            Ok(_) => panic!("missing backend socket should fail after override validation"),
            Err(Ending::Failed(why) | Ending::DaemonLost(why)) => why,
        };
        assert!(
            err.contains("connecting to the memory backend")
                && err.contains("missing-backend.sock"),
            "override validation did not reach backend connect (review 282 finding 1630): {err}"
        );

        // Genuinely mixed final sockets across two devices must still be rejected.
        let mixed = Load {
            snapshot: snap,
            memory: MemoryFrom::Backend(missing_backend),
            resume: false,
            vsock: None,
            overrides: vec![
                Override {
                    id: "dev0".into(),
                    path_on_host: Some("cell:1:10".into()),
                    cladefsd_socket: Some(new_sock),
                },
                Override {
                    id: "dev1".into(),
                    path_on_host: Some("cell:1:11".into()),
                    cladefsd_socket: Some("/other/cladefsd.sock".into()),
                },
            ],
        };
        let mixed_err = match Vmm::load(mixed, &Interrupt(Arc::default())) {
            Ok(_) => panic!("mixed sockets must be rejected"),
            Err(Ending::Failed(why) | Ending::DaemonLost(why)) => why,
        };
        assert!(
            mixed_err.contains("two daemons"),
            "expected two-daemons refusal for mixed final sockets, got: {mixed_err}"
        );

        // Verify HTTP decoder accepts socket-only `cladefs_overrides` without `path_on_host`.
        let body = serde_json::to_vec(&serde_json::json!({
            "snapshot_path": "/tmp/snap",
            "mem_file_path": "/tmp/mem",
            "cladefs_overrides": [
                { "id": "dev0", "cladefsd_socket": "/new/cladefsd.sock" }
            ]
        }))
        .unwrap();
        let parsed =
            action("PUT", "/snapshot/load", &body).expect("socket-only override must parse");
        match parsed {
            Action::Load(parsed) => {
                assert_eq!(parsed.overrides.len(), 1);
                assert_eq!(parsed.overrides[0].path_on_host, None);
                assert_eq!(
                    parsed.overrides[0].cladefsd_socket.as_deref(),
                    Some("/new/cladefsd.sock")
                );
            }
            _ => panic!("expected Action::Load"),
        }

        // Mistyped `path_on_host` must be rejected instead of silently treated as omitted
        // (review 283 finding 1637).
        let bad_body = serde_json::to_vec(&serde_json::json!({
            "snapshot_path": "/tmp/snap",
            "mem_file_path": "/tmp/mem",
            "cladefs_overrides": [
                { "id": "dev0", "path_on_host": 123, "cladefsd_socket": "/new/cladefsd.sock" }
            ]
        }))
        .unwrap();
        assert!(
            action("PUT", "/snapshot/load", &bad_body).is_err(),
            "mistyped path_on_host must be rejected"
        );
    }

    #[test]
    fn plan_rejects_overflowing_pmem_size_mib() {
        let config = serde_json::json!({
            "boot-source": { "kernel_image_path": "/dev/null" },
            "machine-config": { "vcpu_count": 1, "mem_size_mib": 128 },
            "pmem": [{ "id": "disk", "size_mib": (1u64 << 44) + 64 }]
        });
        let err = plan(&config).err().expect("overflowing size_mib must be rejected");
        assert!(err.contains("overflows"), "unexpected error: {err}");
    }

    /// `PUT /snapshot/create` rejects identical `snapshot_path` and `mem_file_path` for both
    /// `Full` and `Diff` snapshots (review 374 #2256).
    #[test]
    fn create_rejects_aliased_snapshot_and_mem_paths() {
        for snapshot_type in ["Full", "Diff"] {
            let body = serde_json::to_vec(&serde_json::json!({
                "snapshot_type": snapshot_type,
                "snapshot_path": "/tmp/same",
                "mem_file_path": "/tmp/same",
            }))
            .unwrap();
            let err = action("PUT", "/snapshot/create", &body)
                .err()
                .expect("aliased snapshot_path and mem_file_path must be rejected");
            assert!(err.contains("distinct"), "unexpected error for {snapshot_type}: {err}");
        }
    }
}
