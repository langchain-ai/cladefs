// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! machined's machines, by name: each one's spec, its state, its console, and, while it runs, its
//! [`Vm`] (in a helper process of its own) and vsock socket. A machine's lifecycle calls (start,
//! delete) take turns on it; reads (get, list, console) never wait for them.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;
use tonic::Status;

use crate::checks;
use crate::cladefs::CladefsBackend;
use crate::console::Console;
use crate::proto::{self, MachineState};
use crate::vmm::{Ended, RestoreSpec, SnapshotCmd, StartContext, Vm};

/// The most machines machined holds, running or not.
const MAX_MACHINES: usize = 4096;
/// The longest path a Unix socket may have, its NUL past it: macOS's (Linux allows 107).
const MAX_SOCKET_PATH: usize = 103;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a machine does now, and how it last ended.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Current {
    state: MachineState,
    last_exit: Option<proto::Exit>,
}

impl Current {
    fn new(state: MachineState, last_exit: Option<proto::Exit>) -> Self {
        Self { state, last_exit }
    }

    pub(crate) fn to_proto(&self) -> proto::MachineStatus {
        proto::MachineStatus { state: self.state.into(), last_exit: self.last_exit.clone() }
    }
}

fn exit(reason: proto::ExitReason, detail: impl Into<String>) -> proto::Exit {
    proto::Exit { reason: reason.into(), detail: detail.into() }
}

fn exit_of(ended: Ended) -> proto::Exit {
    use proto::ExitReason as Why;
    match ended {
        Ended::Stopped => exit(Why::Stopped, ""),
        Ended::Poweroff => exit(Why::Poweroff, ""),
        Ended::Reset => exit(Why::Reset, ""),
        Ended::Shutdown => exit(Why::Shutdown, ""),
        Ended::Failed(why) => exit(Why::Failed, why),
    }
}

#[cfg(target_os = "linux")]
type ForcedDelete =
    futures::future::Shared<futures::future::BoxFuture<'static, Result<(), Status>>>;

/// One machine.
pub(crate) struct Entry {
    name: String,
    spec: proto::MachineSpec,
    /// Held by each lifecycle call, so that they take turns.
    lifecycle: tokio::sync::Mutex<()>,
    /// A forced delete outlives its RPC. Retries join it even while Linux is
    /// still waiting for the last Firecracker thread (board 18399).
    #[cfg(target_os = "linux")]
    pub(crate) forced_delete: std::sync::OnceLock<ForcedDelete>,
    running: Mutex<Option<Arc<Running>>>,
    /// Installed while [`Machines::boot`] is running `Vm::start` so `DeleteMachine { force: true }`
    /// can interrupt a stuck `STARTING` helper before it publishes `running` (review 550 #3563).
    starting_cancel: Mutex<Option<watch::Sender<bool>>>,
    status: watch::Sender<Current>,
    console: Arc<Console>,
    /// Set once it is deleted: streams on it end, and lifecycle calls waiting find it gone.
    deleted: watch::Sender<bool>,
}

/// A machine while it runs.
struct Running {
    vm: Vm,
}

impl Entry {
    pub(crate) fn deleted(&self) -> watch::Receiver<bool> {
        self.deleted.subscribe()
    }

    pub(crate) fn console(&self) -> &Arc<Console> {
        &self.console
    }

    fn running(&self) -> Option<Arc<Running>> {
        lock(&self.running).clone()
    }

    pub(crate) fn to_proto(&self) -> proto::Machine {
        let running = self.running();
        proto::Machine {
            name: self.name.clone(),
            spec: Some(self.spec.clone()),
            status: Some(self.status.borrow().to_proto()),
            vsock_socket: running
                .as_ref()
                .map(|r| r.vm.vsock_socket().to_string_lossy().into_owned())
                .unwrap_or_default(),
            pid: running.as_ref().map_or(0, |r| r.vm.pid()),
            cpu_fingerprint: running
                .as_ref()
                .map(|r| r.vm.cpu_fingerprint().to_owned())
                .unwrap_or_default(),
        }
    }

    /// Takes the lifecycle turn, refusing a machine deleted while it waited.
    async fn turn(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, Status> {
        let turn = self.lifecycle.lock().await;
        if *self.deleted.borrow() {
            return Err(Status::not_found(format!("machine {:?} was deleted", self.name)));
        }
        Ok(turn)
    }

    /// `running` ended as `ended`: if it is still this machine's run, it is freed, STOPPED.
    fn finish(&self, running: &Arc<Running>, ended: Ended) {
        let mut current = lock(&self.running);
        if !current.as_ref().is_some_and(|r| Arc::ptr_eq(r, running)) {
            return;
        }
        current.take();
        self.status.send_replace(Current::new(MachineState::Stopped, Some(exit_of(ended))));
    }

    /// Changes its status with `change` (which says whether it changed it), only while `running`
    /// is this machine's run: a run that ended meanwhile keeps the STOPPED its end set.
    fn while_current(&self, running: &Arc<Running>, change: impl FnOnce(&mut Current) -> bool) {
        let current = lock(&self.running);
        if current.as_ref().is_some_and(|r| Arc::ptr_eq(r, running)) {
            self.status.send_if_modified(change);
        }
    }

    /// `running` is STOPPING, if it still runs.
    fn stopping(&self, running: &Arc<Running>) {
        self.while_current(running, |status| {
            status.state = MachineState::Stopping;
            true
        });
    }

    /// Interrupt whoever owns the lifecycle turn before waiting for it.
    /// Boot publishes running before removing its cancellation sender.
    fn interrupt(&self) {
        if let Some(cancel) = lock(&self.starting_cancel).as_ref() {
            cancel.send_replace(true);
        }
        if let Some(running) = self.running() {
            running.vm.stop();
        }
    }

    /// Stops `running` and waits until it is freed.
    async fn stop_running(&self, running: &Arc<Running>) {
        self.stopping(running);
        running.vm.stop();
        let ended = running.vm.wait().await;
        self.finish(running, ended);
    }
}

/// Guarded machine table and shutdown state so [`Machines::close`] atomically rejects concurrent
/// and subsequent machine creation, insertion, startup, and restoration (board 15108, board 15699).
#[derive(Default)]
struct Entries {
    map: BTreeMap<String, Arc<Entry>>,
    /// Machine names currently undergoing `Vm::restore`. Each mutex is held by the
    /// restoring call's [`RestoreReservation`] until the restore commits into `map`, fails, or
    /// stops its freshly restored helper after seeing `closed = true`, so [`Machines::close`]
    /// awaits every in-flight restore before returning (board 15699).
    restoring: BTreeMap<String, Restoring>,
    closed: bool,
}

struct Restoring {
    inflight: Arc<tokio::sync::Mutex<()>>,
    cancel: watch::Sender<bool>,
}

/// RAII name and capacity reservation held across `Vm::restore` (board 15699).
struct RestoreReservation<'a> {
    machines: &'a Machines,
    cancel: watch::Receiver<bool>,
    name: String,
    /// Cleared under `machines.entries` when committed into `entries.map` so `Drop` cannot remove
    /// a later reservation for the same name if the committed machine is deleted immediately.
    active: bool,
    /// Owned lock on the entry's `restoring` mutex; dropped after `Drop::drop` removes `name`.
    _inflight: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for RestoreReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            lock(&self.machines.entries).restoring.remove(&self.name);
        }
    }
}

/// Every machine.
pub(crate) struct Machines {
    images: PathBuf,
    /// The VMM binary each machine runs in (`firecracker` on Linux, `machined-vm` on macOS).
    helper: PathBuf,
    #[cfg(target_os = "linux")]
    state: PathBuf,
    vsock_dir: PathBuf,
    /// Extent daemon backend (embedded `libcladefs::Daemon` or external `cladefsd` socket); each
    /// VM receives a per-VM cell-scoped Unix socket via `CladefsBackend::serve_vm_cells`. `None`
    /// only in isolated unit tests with mock helpers.
    cladefs: Option<CladefsBackend>,
    #[cfg(target_os = "linux")]
    cgroup_base: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    allow_ungoverned_cgroup: bool,
    #[cfg(target_os = "linux")]
    uid_pool: Arc<crate::vmm::jail::UidPool>,
    entries: Mutex<Entries>,
    /// Each Linux start and its deferred memory cleanup owns a receiver.
    #[cfg(target_os = "linux")]
    memory_work: watch::Sender<()>,
    /// The next vsock socket's number.
    next_socket: AtomicU32,
}

/// Makes `dir`, and empties it of what an earlier machined left: its own directory under the
/// state directory, nothing else.
fn fresh(dir: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::create_dir(dir)
}

impl Machines {
    /// machined's machines, none yet, booting kernels from `images`, keeping what it makes in
    /// `state` (made mode 0700, what an earlier machined left in it removed).
    pub(crate) fn new(
        images: &Path,
        helper: &Path,
        state: &Path,
        cladefs: CladefsBackend,
        #[cfg(target_os = "linux")] cgroup_base: Option<PathBuf>,
        #[cfg(target_os = "linux")] allow_ungoverned_cgroup: bool,
        #[cfg(target_os = "linux")] vm_uid_base: Option<u32>,
    ) -> io::Result<Self> {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
        if !images.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("the images directory {} is not a directory", images.display()),
            ));
        }
        if !helper.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("the VMM binary {} is not there", helper.display()),
            ));
        }
        // Resolve relative `--state` paths to absolute so per-VM socket paths passed to an
        // external `cladefsd` (`ServeVmCells`) do not depend on the external daemon's cwd.
        let state = if state.is_absolute() {
            state.to_owned()
        } else {
            std::env::current_dir()?.join(state)
        };
        match std::fs::DirBuilder::new().mode(0o700).create(&state) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        // SAFETY: A plain system call, which cannot fail.
        let ours = unsafe { libc::geteuid() };
        if std::fs::metadata(&state)?.uid() != ours {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("the state directory {} is not machined's user's", state.display()),
            ));
        }
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
        let vsock_dir = state.join("vsock");
        // The longest socket path machined makes or connects to: "<vsock_dir>/<n>_<port>".
        let longest = vsock_dir.join(format!("{}_{}", u32::MAX, u32::MAX));
        if longest.as_os_str().len() > MAX_SOCKET_PATH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the state directory {} is too long for its vsock sockets' paths ({} bytes \
                     past the {MAX_SOCKET_PATH} a Unix socket's may have)",
                    state.display(),
                    longest.as_os_str().len() - MAX_SOCKET_PATH
                ),
            ));
        }
        fresh(&vsock_dir)?;
        #[cfg(target_os = "linux")]
        let uid_pool = {
            fresh(&state.join("fc"))?;
            crate::vmm::cgroup::VmCgroup::sweep_stale_leaves(cgroup_base.as_deref());
            let base = vm_uid_base.unwrap_or(crate::vmm::jail::DEFAULT_VM_UID_BASE);
            Arc::new(crate::vmm::jail::UidPool::new(base, crate::vmm::jail::DEFAULT_VM_UID_COUNT)?)
        };
        Ok(Self {
            images: images.to_owned(),
            helper: helper.to_owned(),
            #[cfg(target_os = "linux")]
            state,
            vsock_dir,
            cladefs: Some(cladefs),
            #[cfg(target_os = "linux")]
            cgroup_base,
            #[cfg(target_os = "linux")]
            allow_ungoverned_cgroup,
            #[cfg(target_os = "linux")]
            uid_pool,
            entries: Mutex::default(),
            #[cfg(target_os = "linux")]
            memory_work: watch::channel(()).0,
            next_socket: AtomicU32::new(1),
        })
    }

    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    fn start_context(
        &self,
        name: &str,
        vsock_socket: PathBuf,
        cancel: watch::Receiver<bool>,
    ) -> Result<StartContext, Status> {
        Ok(StartContext {
            #[cfg(target_os = "linux")]
            name: name.to_owned(),
            helper: self.helper.clone(),
            images: self.images.clone(),
            #[cfg(target_os = "linux")]
            state: self.state.clone(),
            vsock_socket,
            #[cfg(target_os = "linux")]
            cladefs: self
                .cladefs
                .clone()
                .ok_or_else(|| Status::internal("embedded cladefs daemon unavailable"))?,
            #[cfg(not(target_os = "linux"))]
            cladefs: self.cladefs.clone(),
            #[cfg(target_os = "linux")]
            cgroup_base: self.cgroup_base.clone(),
            #[cfg(target_os = "linux")]
            allow_ungoverned_cgroup: self.allow_ungoverned_cgroup,
            #[cfg(target_os = "linux")]
            uid_pool: Arc::clone(&self.uid_pool),
            #[cfg(target_os = "linux")]
            memory_work: self.memory_work.subscribe(),
            cancel,
        })
    }

    /// The machine named `name`.
    pub(crate) fn get(&self, name: &str) -> Result<Arc<Entry>, Status> {
        lock(&self.entries)
            .map
            .get(name)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("no machine {name:?}")))
    }

    /// Every machine, by name.
    pub(crate) fn list(&self) -> Vec<Arc<Entry>> {
        lock(&self.entries).map.values().cloned().collect()
    }

    /// Adds a machine of `spec`, made into `plan`, CREATED.
    fn insert(&self, name: &str, spec: proto::MachineSpec) -> Result<Arc<Entry>, Status> {
        let mut entries = lock(&self.entries);
        if entries.closed {
            return Err(Status::unavailable("machined is shutting down"));
        }
        if entries.map.contains_key(name) || entries.restoring.contains_key(name) {
            return Err(Status::already_exists(format!("machine {name:?} exists")));
        }
        if entries.map.len() + entries.restoring.len() >= MAX_MACHINES {
            return Err(Status::resource_exhausted(format!(
                "machined holds {MAX_MACHINES} machines, its most"
            )));
        }
        let entry = Arc::new(Entry {
            name: name.to_owned(),
            spec,
            lifecycle: tokio::sync::Mutex::new(()),
            #[cfg(target_os = "linux")]
            forced_delete: Default::default(),
            running: Mutex::new(None),
            starting_cancel: Mutex::new(None),
            status: watch::channel(Current::new(MachineState::Created, None)).0,
            console: Console::new(),
            deleted: watch::channel(false).0,
        });
        entries.map.insert(name.to_owned(), entry.clone());
        Ok(entry)
    }

    /// Atomically reserves `name` and a slot against `MAX_MACHINES` before spawning a restore
    /// helper, returning an RAII guard that releases the reservation on error/drop and lets
    /// [`Machines::close`] wait for the in-flight restore to finish or stop its helper (board
    /// 15699).
    fn reserve_restore(&self, name: &str) -> Result<RestoreReservation<'_>, Status> {
        let inflight = Arc::new(tokio::sync::Mutex::new(()));
        let guard = inflight.clone().try_lock_owned().expect("fresh mutex is unlocked");
        let mut entries = lock(&self.entries);
        if entries.closed {
            return Err(Status::unavailable("machined is shutting down"));
        }
        if entries.map.contains_key(name) || entries.restoring.contains_key(name) {
            return Err(Status::already_exists(format!("machine {name:?} exists")));
        }
        if entries.map.len() + entries.restoring.len() >= MAX_MACHINES {
            return Err(Status::resource_exhausted(format!(
                "machined holds {MAX_MACHINES} machines, its most"
            )));
        }
        let (cancel, rx) = watch::channel(false);
        entries.restoring.insert(name.to_owned(), Restoring { inflight, cancel });
        Ok(RestoreReservation {
            machines: self,
            cancel: rx,
            name: name.to_owned(),
            active: true,
            _inflight: guard,
        })
    }

    /// Makes a machine, CREATED.
    pub(crate) async fn create(
        &self,
        name: String,
        spec: proto::MachineSpec,
    ) -> Result<Arc<Entry>, Status> {
        if lock(&self.entries).closed {
            return Err(Status::unavailable("machined is shutting down"));
        }
        checks::name("machine", &name)?;
        let images = self.images.clone();
        // Checked here, once, and planned again by its helper as it boots.
        let spec = tokio::task::spawn_blocking(move || {
            checks::plan(&images, &spec)?;
            Ok::<_, Status>(spec)
        })
        .await
        .map_err(|e| Status::internal(format!("checking a spec failed: {e}")))??;
        self.insert(&name, spec)
    }

    /// Boots a CREATED or STOPPED machine.
    pub(crate) async fn start(&self, entry: &Arc<Entry>) -> Result<(), Status> {
        let _turn = entry.turn().await?;
        if lock(&self.entries).closed {
            return Err(Status::unavailable("machined is shutting down"));
        }
        let state = entry.status.borrow().state;
        if !matches!(state, MachineState::Created | MachineState::Stopped) {
            return Err(Status::failed_precondition(format!(
                "machine {:?} is {}, not CREATED or STOPPED",
                entry.name,
                state.as_str_name()
            )));
        }
        // Restored machines have no cold-boot spec (`boot: None`): fail cleanly with
        // FAILED_PRECONDITION before mutating state to STARTING or spawning a helper (review 541
        // #3508).
        if entry.spec.boot.is_none() {
            return Err(Status::failed_precondition(format!(
                "machine {:?} was restored from a snapshot without a boot spec and cannot be \
                 cold-started; delete it and create or restore a new machine",
                entry.name
            )));
        }
        self.boot(entry).await
    }

    /// Starts `entry` in a helper of its own, its turn held: RUNNING, or STOPPED with a
    /// BOOT_FAILED exit.
    async fn boot(&self, entry: &Arc<Entry>) -> Result<(), Status> {
        struct ClearStarting<'a>(&'a Mutex<Option<watch::Sender<bool>>>);
        impl Drop for ClearStarting<'_> {
            fn drop(&mut self) {
                lock(self.0).take();
            }
        }
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            // Publish cancellation under the same lock that closes admissions.
            // Otherwise close can miss a boot between admission and registration.
            let entries = lock(&self.entries);
            if entries.closed {
                return Err(Status::unavailable("machined is shutting down"));
            }
            let mut starting = lock(&entry.starting_cancel);
            // A forced delete publishes intent before interrupt takes this
            // lock. Either it sees our sender, or we see it and never boot.
            #[cfg(target_os = "linux")]
            if entry.forced_delete.get().is_some() {
                return Err(Status::cancelled("machine is being deleted"));
            }
            *starting = Some(cancel_tx);
        }
        let _clear_starting = ClearStarting(&entry.starting_cancel);

        entry.status.send_replace(Current::new(MachineState::Starting, None));
        let socket =
            self.vsock_dir.join(self.next_socket.fetch_add(1, Ordering::Relaxed).to_string());
        let console = entry.console.writer();
        let started = match self.start_context(&entry.name, socket, cancel_rx) {
            Ok(ctx) => Vm::start(ctx, entry.spec.clone(), console).await,
            Err(status) => Err(status),
        };
        let vm = match started {
            Ok(vm) => vm,
            Err(status) => {
                entry.status.send_replace(Current::new(
                    MachineState::Stopped,
                    Some(exit(proto::ExitReason::BootFailed, status.message())),
                ));
                return Err(status);
            }
        };
        let running = Arc::new(Running { vm });
        // Publish `running` BEFORE `_clear_starting` drops `starting_cancel` so a concurrent
        // `DeleteMachine { force: true }` cannot miss the STARTING -> RUNNING handoff (review 550
        // #3563).
        *lock(&entry.running) = Some(running.clone());
        entry.status.send_replace(Current::new(MachineState::Running, None));
        let entry = entry.clone();
        tokio::spawn(async move {
            let ended = running.vm.wait().await;
            entry.finish(&running, ended);
        });
        Ok(())
    }

    /// Deletes a machine: one not running, or with `force`, any, stopped first.
    pub(crate) async fn delete(&self, entry: &Arc<Entry>, force: bool) -> Result<(), Status> {
        if force {
            entry.interrupt();
        }
        let _turn = entry.turn().await?;
        if let Some(running) = entry.running() {
            if !force {
                return Err(Status::failed_precondition(format!(
                    "machine {:?} runs: stop it first, or delete it with force",
                    entry.name
                )));
            }
            entry.stop_running(&running).await;
        }
        lock(&self.entries).map.remove(&entry.name);
        entry.deleted.send_replace(true);
        Ok(())
    }

    /// Pauses a RUNNING machine: SUSPENDED.
    pub(crate) async fn pause(&self, entry: &Arc<Entry>) -> Result<(), Status> {
        let _turn = entry.turn().await?;
        let state = entry.status.borrow().state;
        if state != MachineState::Running {
            return Err(Status::failed_precondition(format!(
                "machine {:?} is {}, not RUNNING",
                entry.name,
                state.as_str_name()
            )));
        }
        let running = entry.running().ok_or_else(|| {
            Status::failed_precondition(format!("machine {:?} is not running", entry.name))
        })?;
        running.vm.pause().await?;
        entry.while_current(&running, |status| {
            status.state = MachineState::Suspended;
            true
        });
        Ok(())
    }

    /// Resumes a SUSPENDED machine: RUNNING.
    pub(crate) async fn resume(&self, entry: &Arc<Entry>) -> Result<(), Status> {
        let _turn = entry.turn().await?;
        let state = entry.status.borrow().state;
        if state != MachineState::Suspended {
            return Err(Status::failed_precondition(format!(
                "machine {:?} is {}, not SUSPENDED",
                entry.name,
                state.as_str_name()
            )));
        }
        let running = entry.running().ok_or_else(|| {
            Status::failed_precondition(format!("machine {:?} is not running", entry.name))
        })?;
        running.vm.resume().await?;
        entry.while_current(&running, |status| {
            status.state = MachineState::Running;
            true
        });
        Ok(())
    }

    /// Takes a snapshot of a SUSPENDED machine.
    pub(crate) async fn snapshot(
        &self,
        entry: &Arc<Entry>,
        snapshot_path: String,
        memory_path: String,
        for_migration: bool,
    ) -> Result<proto::SnapshotMachineResponse, Status> {
        checks::host_path("snapshot_path", &snapshot_path)?;
        checks::optional_host_path("memory_path", &memory_path)?;
        let _turn = entry.turn().await?;
        let state = entry.status.borrow().state;
        if state != MachineState::Suspended {
            return Err(Status::failed_precondition(format!(
                "machine {:?} is {}, not SUSPENDED: pause it first",
                entry.name,
                state.as_str_name()
            )));
        }
        let running = entry.running().ok_or_else(|| {
            Status::failed_precondition(format!("machine {:?} is not running", entry.name))
        })?;
        let reply =
            running.vm.snapshot(SnapshotCmd { snapshot_path, memory_path, for_migration }).await?;
        Ok(proto::SnapshotMachineResponse {
            memory_tenant: reply.memory_tenant,
            memory_cell: reply.memory_cell,
            memory_version: reply.memory_version,
            memory_ephemeral: reply.memory_ephemeral,
            cpu_fingerprint: reply.cpu_fingerprint,
        })
    }

    /// Releases a SUSPENDED machine's extent store cells for live migration hand-over.
    pub(crate) async fn release_cells(&self, entry: &Arc<Entry>) -> Result<(), Status> {
        let _turn = entry.turn().await?;
        let state = entry.status.borrow().state;
        if state != MachineState::Suspended {
            return Err(Status::failed_precondition(format!(
                "machine {:?} is {}, not SUSPENDED: pause it first",
                entry.name,
                state.as_str_name()
            )));
        }
        let running = entry.running().ok_or_else(|| {
            Status::failed_precondition(format!("machine {:?} is not running", entry.name))
        })?;
        running.vm.release_cells().await
    }

    /// Reopens a SUSPENDED machine's released extent store cells after an aborted migration.
    pub(crate) async fn reopen_cells(&self, entry: &Arc<Entry>) -> Result<(), Status> {
        let _turn = entry.turn().await?;
        let state = entry.status.borrow().state;
        if state != MachineState::Suspended {
            return Err(Status::failed_precondition(format!(
                "machine {:?} is {}, not SUSPENDED",
                entry.name,
                state.as_str_name()
            )));
        }
        let running = entry.running().ok_or_else(|| {
            Status::failed_precondition(format!("machine {:?} is not running", entry.name))
        })?;
        running.vm.reopen_cells().await
    }

    /// Creates and starts a new machine restored from a snapshot.
    pub(crate) async fn restore(
        &self,
        req: proto::RestoreMachineRequest,
    ) -> Result<Arc<Entry>, Status> {
        checks::name("machine", &req.name)?;
        checks::host_path("snapshot_path", &req.snapshot_path)?;
        let mem_path = checks::optional_host_path("memory_path", &req.memory_path)?;
        let mem_sock =
            checks::optional_host_path("memory_backend_socket", &req.memory_backend_socket)?;
        if mem_path.is_some() == mem_sock.is_some() {
            return Err(Status::invalid_argument(
                "RestoreMachine requires exactly one of memory_path or memory_backend_socket",
            ));
        }
        if let Some(root) = &req.root
            && root.cell == 0
        {
            return Err(Status::invalid_argument("root: cell 0 names no cell"));
        }
        checks::validate_restore_extra_disks(req.root.as_ref(), &req.extra_disks)?;
        if let Some(net) = &req.network {
            checks::network(net)?;
        }
        checks::vsock_ports(&req.vsock_listen_ports)?;
        checks::labels(&req.labels)?;

        // Reserve the name and capacity slot before spawning the helper so concurrent creates,
        // restores, and `Machines::close` cannot race with this restore (board 15699).
        let mut reservation = self.reserve_restore(&req.name)?;

        let console = Console::new();
        let socket =
            self.vsock_dir.join(self.next_socket.fetch_add(1, Ordering::Relaxed).to_string());
        let restore_spec = RestoreSpec {
            snapshot_path: req.snapshot_path,
            memory_path: req.memory_path,
            memory_backend_socket: req.memory_backend_socket,
            root: req.root,
            extra_disks: req.extra_disks,
            network: req.network,
            vsock_listen_ports: req.vsock_listen_ports,
            resume: req.resume,
        };
        let ctx = self.start_context(&req.name, socket, reservation.cancel.clone())?;
        let (vm, mut spec) = Vm::restore(ctx, restore_spec, console.writer()).await?;
        spec.labels = req.labels;

        let initial_state =
            if req.resume { MachineState::Running } else { MachineState::Suspended };
        let running = Arc::new(Running { vm });
        let entry = Arc::new(Entry {
            name: req.name.clone(),
            spec,
            lifecycle: tokio::sync::Mutex::new(()),
            #[cfg(target_os = "linux")]
            forced_delete: Default::default(),
            running: Mutex::new(Some(running.clone())),
            starting_cancel: Mutex::new(None),
            status: watch::channel(Current::new(initial_state, None)).0,
            console,
            deleted: watch::channel(false).0,
        });
        let insert_err = {
            let mut entries = lock(&self.entries);
            if entries.closed {
                Some(Status::unavailable("machined is shutting down"))
            } else {
                entries.restoring.remove(&req.name);
                reservation.active = false;
                entries.map.insert(req.name, entry.clone());
                None
            }
        };
        if let Some(err) = insert_err {
            // Stop the helper BEFORE dropping `reservation` so `Machines::close` does not return
            // while the freshly restored helper process is still alive (board 15699).
            entry.stop_running(&running).await;
            drop(reservation);
            return Err(err);
        }
        drop(reservation);
        let waiter = entry.clone();
        tokio::spawn(async move {
            let ended = running.vm.wait().await;
            waiter.finish(&running, ended);
        });
        Ok(entry)
    }

    /// As machined goes: atomically marks `Machines` closed (rejecting concurrent/subsequent
    /// `insert`/`create`/`start`/`restore`), stops every machine, waits until each is freed and
    /// every in-flight restore completes or stops its helper, and removes them all, which ends the
    /// streams on them (board 15108, board 15699).
    pub(crate) async fn close(&self) {
        let (entries, restoring) = {
            let mut guard = lock(&self.entries);
            guard.closed = true;
            (std::mem::take(&mut guard.map), std::mem::take(&mut guard.restoring))
        };
        // Signal the entire set before waiting for any one lifecycle turn.
        for restore in restoring.values() {
            restore.cancel.send_replace(true);
        }
        for entry in entries.values() {
            entry.interrupt();
        }
        let closing = entries.values().map(|entry| async move {
            let _turn = entry.lifecycle.lock().await;
            if let Some(running) = entry.running() {
                entry.stop_running(&running).await;
            }
            entry.deleted.send_replace(true);
        });
        // Await every in-flight restore reservation so `close()` never returns while a restore
        // helper is still being spawned or torn down (board 15699).
        let draining_restores = restoring.into_values().map(|restore| async move {
            let _done = restore.inflight.lock().await;
        });
        futures::future::join(
            futures::future::join_all(closing),
            futures::future::join_all(draining_restores),
        )
        .await;
        // No new starts or restores can register after their turns drain.
        #[cfg(target_os = "linux")]
        self.memory_work.closed().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn forced_delete_retries_share_teardown_after_rpc_cancellation() {
        use crate::proto::machined_server::Machined;
        use crate::service::Service;
        let dir = tempfile::tempdir().unwrap();
        let machines = Arc::new(
            Machines::new(
                dir.path(),
                &std::env::current_exe().unwrap(),
                &dir.path().join("state"),
                CladefsBackend::Embedded(libcladefs::Daemon::new().unwrap()),
                None,
                true,
                None,
            )
            .unwrap(),
        );
        let service = Service::new(machines.clone());
        let entry = machines.insert("stuck", proto::MachineSpec::default()).unwrap();
        let turn = entry.turn().await.unwrap();
        let (cancel, mut started) = watch::channel(false);
        *lock(&entry.starting_cancel) = Some(cancel);
        let delete = || {
            service.delete_machine(tonic::Request::new(proto::DeleteMachineRequest {
                name: "stuck".into(),
                force: true,
            }))
        };
        let mut first = delete();
        assert!(futures::poll!(&mut first).is_pending());
        started.changed().await.unwrap();
        drop(first);
        let mut retry = delete();
        assert!(futures::poll!(&mut retry).is_pending());
        tokio::task::yield_now().await;
        assert!(!*entry.deleted.borrow());
        assert!(!started.has_changed().unwrap(), "retry interrupted the same VM again");
        // A start already queued ahead of the delete can reach registration
        // after the interrupt. It must never enter VM startup.
        lock(&entry.starting_cancel).take();
        assert_eq!(machines.boot(&entry).await.unwrap_err().code(), tonic::Code::Cancelled);
        assert_eq!(entry.status.borrow().state, MachineState::Created);
        drop(turn);
        retry.await.unwrap();
        assert!(*entry.deleted.borrow());
        assert!(machines.get("stuck").is_err());
    }

    /// Hold two lifecycle turns as a stuck boot and a restore would. A drain
    /// must signal both before either returns, then wait for both cleanups.
    #[tokio::test]
    async fn close_interrupts_before_waiting_for_start_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = libcladefs::Daemon::new().unwrap();
        let machines = Machines::new(
            dir.path(),
            &std::env::current_exe().unwrap(),
            &dir.path().join("state"),
            CladefsBackend::Embedded(daemon),
            #[cfg(target_os = "linux")]
            None,
            #[cfg(target_os = "linux")]
            true,
            #[cfg(target_os = "linux")]
            None,
        )
        .unwrap();
        let entry = machines.insert("starting", proto::MachineSpec::default()).unwrap();
        let turn = entry.turn().await.unwrap();
        let (cancel, started) = watch::channel(false);
        *lock(&entry.starting_cancel) = Some(cancel);
        let restore = machines.reserve_restore("restoring").unwrap();
        #[cfg(target_os = "linux")]
        let deferred_delete = machines.memory_work.subscribe();
        let close = machines.close();
        tokio::pin!(close);
        assert!(futures::poll!(&mut close).is_pending());
        assert!(*started.borrow() && *restore.cancel.borrow());
        drop(turn);
        assert!(futures::poll!(&mut close).is_pending());
        assert!(machines.reserve_restore("late").is_err());
        drop(restore);
        #[cfg(target_os = "linux")]
        {
            assert!(futures::poll!(&mut close).is_pending());
            drop(deferred_delete);
        }
        close.await;
        assert!(*entry.deleted.borrow());
    }
}
