// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Dedicated VM thread owning a `v8_wasm::Isolate` and driving `unkernel.wasm`
//! via JSPI (`wasm_switch_to`, `poll_oneoff`, `sched_yield`, `proc_exit`).

use crate::block::{BlockDisk, BlockHost};
use crate::dax::{
    DAX_REQUIRED_IMPORTS, DaxDevice, DaxHost, IRQ_DAX, WASM_PAGE_SIZE, apply_dax_mem_limit,
};
use crate::jit::JitHost;
use crate::shm::ShmHost;
use crate::tty::{self, ExecOutput, TTY_PORT};
use crate::vsock::{
    DEFAULT_BUF_ALLOC, IRQ_VSOCK, VsockAction, VsockHost, VsockNotifyFn, VsockStream,
};
use crate::wasi::{ConsoleSink, ERRNO_SUCCESS, EXIT_PANIC, RamSlice, WasiHost};
use crate::wasm_cache::{self, WasmCacheKey};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use v8_wasm::{
    ImportKind, Isolate, PromiseId, PromiseOutcome, TerminateHandle, WasmInstance, WasmMemory,
    WasmModule, WasmVal,
};

const ENODEV: i32 = 19;
const ENOSYS: i32 = 38;

/// How an `unkernel` guest run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitKind {
    Halt,
    Panic,
    Trap,
    Fatal,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitResult {
    pub code: u32,
    pub kind: ExitKind,
    pub reason: String,
}

/// Configuration for booting an in-process `unkernel` VM.
pub struct VmConfig {
    /// Raw bytes of `unkernel.wasm` (or `vmlinux` wasm64 module).
    pub kernel_wasm: Vec<u8>,
    /// Optional initramfs bytes (overrides bundled `unkernel.initrd` custom section).
    pub initrd: Option<Vec<u8>>,
    /// Optional Linux kernel command line (overrides bundled `unkernel.cmdline`).
    pub cmdline: Option<String>,
    /// Guest RAM in MiB (below 4 GiB). Defaults to 256 MiB.
    pub memory_mib: u64,
    /// Enable `kwemu` JIT tier (`WasmJitPool`). Defaults to `true`.
    pub jit: bool,
    /// Enable `kwvsock` (`AF_VSOCK`). Defaults to `true`.
    pub vsock: bool,
    /// Per-connection `kwvsock` receive/transmit credit window in bytes (clamped to
    /// `[64 KiB, MAX_BUF_ALLOC]`). Defaults to `DEFAULT_BUF_ALLOC` (256 KiB).
    pub vsock_buf_alloc: u32,
    /// Enable `kwshm` (`/dev/kwshm` guest-exported shared memory). Defaults to `true`.
    pub shm: bool,
    /// Attached `kwdax` devices (`/dev/kwdax0`, ...).
    pub dax: Vec<Box<dyn DaxDevice>>,
    /// Attached `kwblk` block devices (`/dev/wda`, `/dev/wdb`, ...) for stock `unkernel.wasm`.
    pub block: Vec<Box<dyn BlockDisk>>,
    /// Optional callback receiving guest console stdout bytes.
    pub console_sink: Option<ConsoleSink>,
    /// Optional on-disk path for caching V8's compiled native Wasm module across boots.
    pub wasm_cache: Option<PathBuf>,
}

impl VmConfig {
    pub fn new(kernel_wasm: Vec<u8>) -> Self {
        Self {
            kernel_wasm,
            initrd: None,
            cmdline: None,
            memory_mib: 256,
            jit: true,
            vsock: true,
            vsock_buf_alloc: DEFAULT_BUF_ALLOC,
            shm: true,
            dax: Vec::new(),
            block: Vec::new(),
            console_sink: None,
            wasm_cache: None,
        }
    }
}

enum VmCommand {
    VsockConnect {
        port: u32,
        timeout: Duration,
        reply: mpsc::Sender<io::Result<VsockStream>>,
    },
    VsockAction(VsockAction),
    /// Copies `len` bytes out of guest `kwshm` export `export_id` at `offset` into `dst_ptr`.
    /// Caller blocks unconditionally on `reply` until the VM thread completes or drops the command.
    ShmRead {
        export_id: u32,
        offset: usize,
        dst_ptr: usize,
        len: usize,
        reply: mpsc::Sender<io::Result<()>>,
    },
    /// Copies `len` bytes from `src_ptr` into guest `kwshm` export `export_id` at `offset`.
    /// Caller blocks unconditionally on `reply` until the VM thread completes or drops the command.
    ShmWrite {
        export_id: u32,
        offset: usize,
        src_ptr: usize,
        len: usize,
        reply: mpsc::Sender<io::Result<()>>,
    },
    CommitDax {
        reply: mpsc::Sender<Result<()>>,
    },
    SaveWasmCache,
    Stop {
        commit_dax: bool,
        reply: mpsc::Sender<Result<Option<ExitResult>>>,
    },
}

struct WakeState {
    queue: VecDeque<VmCommand>,
    closed: bool,
}

struct WakeQueue {
    state: Mutex<WakeState>,
    cv: Condvar,
}

impl WakeQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WakeState { queue: VecDeque::new(), closed: false }),
            cv: Condvar::new(),
        })
    }

    fn push(&self, cmd: VmCommand) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            // Drop `cmd` immediately so its reply sender disconnects without stalling caller.
            drop(cmd);
            return;
        }
        st.queue.push_back(cmd);
        self.cv.notify_one();
    }

    fn drain(&self, out: &mut Vec<VmCommand>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        out.extend(st.queue.drain(..));
    }

    fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        st.queue.clear();
        self.cv.notify_all();
    }

    fn wait_until(&self, deadline: Option<Instant>) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.queue.is_empty() || st.closed {
            return;
        }
        match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    return;
                }
                let wait = dl.saturating_duration_since(now).min(Duration::from_secs(60));
                drop(self.cv.wait_timeout(st, wait));
            }
            None => {
                drop(self.cv.wait_timeout(st, Duration::from_secs(60)));
            }
        }
    }
}

struct VmState {
    iso: Isolate,
    mem: WasmMemory,
    ram_bytes: u64,
    shared_memory: bool,
    irq_addr: Option<usize>,
    init_flag_addr: u64,
    wasi: WasiHost,
    dax: DaxHost,
    block: BlockHost,
    jit: JitHost,
    vsock: VsockHost,
    shm: ShmHost,
    resumers: HashMap<i64, PromiseId>,
    pending_forks: VecDeque<(i64, i64)>,
    pending_wake: bool,
    exit_result: Option<ExitResult>,
    exit_shared: Arc<Mutex<Option<ExitResult>>>,
}

impl VmState {
    fn ram(&self) -> RamSlice {
        let span = self.mem.span();
        let len = (self.ram_bytes as usize).min(span.byte_length);
        // SAFETY: `self.mem` is alive on this isolate thread and `[0..len]` is RW guest RAM.
        unsafe { RamSlice::new(span.data, len) }
    }

    fn raise_irq(&mut self, bit: u32) {
        if self.exit_result.is_some() {
            return;
        }
        if let Some(addr) = self.irq_addr {
            let ram = self.ram();
            let mask = 1u32 << bit;
            if self.shared_memory {
                // A stale guest interrupt address cannot receive an interrupt.
                let _ = ram.atomic_or_u32(addr, mask);
            } else if let Some(cur) = ram.read_u32(addr) {
                // A stale guest interrupt address cannot receive an interrupt.
                let _ = ram.write_u32(addr, cur | mask);
            }
        }
        self.pending_wake = true;
    }

    fn record_exit(&mut self, res: ExitResult) {
        if self.exit_result.is_some() {
            return;
        }
        log::debug!(
            "unkernel_host: guest exited ({:?}, code={}): {}",
            res.kind,
            res.code,
            res.reason
        );
        self.exit_result = Some(res.clone());
        *self.exit_shared.lock().unwrap_or_else(|e| e.into_inner()) = Some(res);

        // Unwind every parked JSPI stack so V8 releases all continuation roots.
        let parked: Vec<PromiseId> = self.resumers.drain().map(|(_, p)| p).collect();
        for pid in parked {
            // The guest may have already discarded this promise's stack.
            let _ = self.iso.reject_promise_stack_dropped(pid);
        }
        while let Some(pid) = self.wasi.yield_waiters.pop_front() {
            // The guest may have already discarded this promise's stack.
            let _ = self.iso.reject_promise_stack_dropped(pid);
        }
        if let Some(poll) = self.wasi.idle_wait.take() {
            // The guest may have already discarded this promise's stack.
            let _ = self.iso.reject_promise_stack_dropped(poll.promise_id);
        }
        self.vsock.abort_all();
        self.shm.clear();
    }

    fn wake_idle_if_needed(&mut self, now: Instant) -> bool {
        let should_wake = match &self.wasi.idle_wait {
            None => return false,
            Some(poll) => {
                self.exit_result.is_some()
                    || self.pending_wake
                    || poll.wake_at.is_some_and(|at| now >= at)
            }
        };
        if !should_wake {
            return false;
        }
        self.pending_wake = false;
        let Some(poll) = self.wasi.idle_wait.take() else {
            return false;
        };
        if self.exit_result.is_some() {
            // The guest may have already discarded this promise's stack.
            let _ = self.iso.reject_promise_stack_dropped(poll.promise_id);
        } else {
            let ram = self.ram();
            let rc = self.wasi.write_events(&ram, poll.out_ptr, poll.nevents_ptr, &poll.subs);
            // The guest may have already discarded this promise's stack.
            let _ = self.iso.resolve_promise(poll.promise_id, WasmVal::I32(rc));
        }
        true
    }
}

/// Handle to a running in-process `unkernel` Linux VM hosted on a dedicated V8 isolate thread.
pub struct UnkernelVm {
    wake: Arc<WakeQueue>,
    exit_shared: Arc<Mutex<Option<ExitResult>>>,
    terminate: TerminateHandle,
    fingerprint: String,
    used_wasm_cache: bool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl UnkernelVm {
    /// Boots an `unkernel.wasm` guest in-process on a dedicated V8 isolate thread.
    pub fn boot(config: VmConfig) -> Result<Self> {
        let wake = WakeQueue::new();
        let exit_shared = Arc::new(Mutex::new(None));
        let (boot_tx, boot_rx) = mpsc::channel::<Result<(String, TerminateHandle, bool)>>();

        let wake_thread = Arc::clone(&wake);
        let exit_thread = Arc::clone(&exit_shared);
        let thread = thread::Builder::new()
            .name("cladefs-unkernel".into())
            .spawn(move || {
                run_vm_thread(config, wake_thread, exit_thread, boot_tx);
            })
            .context("spawning cladefs-unkernel thread")?;

        let (fingerprint, terminate, used_wasm_cache) = match boot_rx.recv() {
            Ok(Ok(info)) => info,
            Ok(Err(err)) => {
                // Joining for teardown. A panicked worker has already stopped.
                let _ = thread.join();
                return Err(err);
            }
            // A lost bootstrap channel fails startup.
            Err(_) => {
                // Joining for teardown. A panicked worker has already stopped.
                let _ = thread.join();
                bail!("cladefs-unkernel thread exited before reporting boot status");
            }
        };

        Ok(Self {
            wake,
            exit_shared,
            terminate,
            fingerprint,
            used_wasm_cache,
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Returns the guest kernel's `linux_banner` string read at instantiation.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns `true` if this boot deserialized compiled native code from `VmConfig::wasm_cache`.
    pub fn used_wasm_cache(&self) -> bool {
        self.used_wasm_cache
    }

    /// Returns `Some(ExitResult)` if the guest kernel has exited (clean halt, panic, or trap).
    pub fn exit_result(&self) -> Option<ExitResult> {
        self.exit_shared.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Connects directly to a guest `AF_VSOCK` port (e.g. `5640` for `cladefs-9pd`).
    pub fn connect_vsock(&self, port: u32, timeout: Duration) -> Result<VsockStream> {
        if let Some(ex) = self.exit_result() {
            bail!("unkernel already exited ({:?}: {})", ex.kind, ex.reason);
        }
        let (tx, rx) = mpsc::channel();
        self.wake.push(VmCommand::VsockConnect { port, timeout, reply: tx });
        match rx.recv_timeout(timeout + Duration::from_secs(1)) {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(err)) => Err(err.into()),
            Err(_) => bail!("timed out connecting to guest vsock:{port}"),
        }
    }

    /// Reads `dst.len()` bytes from guest `kwshm` export `export_id` at `offset` directly into
    /// `dst` on the V8 isolate thread (zero intermediate allocation).
    pub fn shm_read_slice(&self, export_id: u32, offset: usize, dst: &mut [u8]) -> io::Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        if self.exit_result().is_some() {
            return Err(io::Error::from_raw_os_error(libc::ECONNRESET));
        }
        let (tx, rx) = mpsc::channel();
        self.wake.push(VmCommand::ShmRead {
            export_id,
            offset,
            dst_ptr: dst.as_mut_ptr() as usize,
            len: dst.len(),
            reply: tx,
        });
        // Block unconditionally until the VM thread replies or closes the queue, guaranteeing `dst`
        // remains alive for the full duration of the VM thread's slice access.
        match rx.recv() {
            Ok(res) => res,
            Err(_) => Err(io::Error::from_raw_os_error(libc::ECONNRESET)),
        }
    }

    /// Writes `src` into writable guest `kwshm` export `export_id` at `offset` directly from
    /// `src` on the V8 isolate thread (zero intermediate allocation).
    pub fn shm_write_slice(&self, export_id: u32, offset: usize, src: &[u8]) -> io::Result<()> {
        if src.is_empty() {
            return Ok(());
        }
        if self.exit_result().is_some() {
            return Err(io::Error::from_raw_os_error(libc::ECONNRESET));
        }
        let (tx, rx) = mpsc::channel();
        self.wake.push(VmCommand::ShmWrite {
            export_id,
            offset,
            src_ptr: src.as_ptr() as usize,
            len: src.len(),
            reply: tx,
        });
        // Block unconditionally until the VM thread replies or closes the queue, guaranteeing `src`
        // remains alive for the full duration of the VM thread's slice access.
        match rx.recv() {
            Ok(res) => res,
            Err(_) => Err(io::Error::from_raw_os_error(libc::ECONNRESET)),
        }
    }

    /// Runs `program` with `args` (and optional `stdin` bytes) inside the guest via `kwtty` (vsock:1022).
    /// Retries connecting to `kwtty` while the guest finishes booting until `timeout` expires.
    pub fn exec(
        &self,
        program: &str,
        args: &[&str],
        input: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<ExecOutput> {
        let deadline = Instant::now() + timeout;
        let stream = self.connect_kwtty_retry(deadline)?;
        tty::exec_via_stream(stream, program, args, input, Some(deadline))
    }

    /// Opens a raw bidirectional stream to `127.0.0.1:<tcp_port>` inside the guest via `kwtty CONNECT`.
    pub fn connect_guest_tcp(&self, tcp_port: u16, timeout: Duration) -> Result<VsockStream> {
        let deadline = Instant::now() + timeout;
        let stream = self.connect_vsock(TTY_PORT, timeout)?;
        tty::connect_tcp_via_stream(stream, tcp_port, Some(deadline))
    }

    /// Schedules an asynchronous, non-blocking write of `VmConfig::wasm_cache` if this boot did
    /// not hit the cache and the cache file does not exist yet (board 17010).
    ///
    /// Called once the guest reaches readiness so subsequent concurrent sandboxes on the same host
    /// can hit the shared cache immediately instead of waiting for the first sandbox to stop.
    pub fn save_wasm_cache_if_missing(&self) {
        if !self.used_wasm_cache && self.exit_result().is_none() {
            self.wake.push(VmCommand::SaveWasmCache);
        }
    }

    /// Commits all attached writable DAX devices on the VM thread and returns any error.
    pub fn commit_dax(&self) -> Result<()> {
        if let Some(ex) = self.exit_result() {
            bail!("refusing DAX commit after guest kernel exited ({:?}: {})", ex.kind, ex.reason);
        }
        let (tx, rx) = mpsc::channel();
        self.wake.push(VmCommand::CommitDax { reply: tx });
        rx.recv().context("unkernel VM thread stopped before completing DAX commit")?
    }

    /// Cleanly stops the VM, detaches/closes all DAX devices (committing dirty pages
    /// only if `commit_dax` is `true`), and joins the VM thread. Idempotent across calls.
    pub fn stop(&self, commit_dax: bool) -> Result<Option<ExitResult>> {
        self.stop_inner(commit_dax)
    }

    fn stop_inner(&self, commit_dax: bool) -> Result<Option<ExitResult>> {
        let Some(handle) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            if commit_dax {
                bail!("cannot commit DAX: unkernel VM is already stopped");
            }
            return Ok(self.exit_result());
        };
        let (tx, rx) = mpsc::channel();
        self.wake.push(VmCommand::Stop { commit_dax, reply: tx });
        let res = match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if commit_dax {
                    Err(anyhow!(
                        "unkernel VM exited before completing requested DAX commit ({:?})",
                        self.exit_result()
                    ))
                } else {
                    Ok(self.exit_result())
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Guest is stuck in a tight Wasm loop without yielding: force-terminate V8.
                self.terminate.terminate();
                self.wake.push(VmCommand::Stop { commit_dax: false, reply: mpsc::channel().0 });
                Err(anyhow!("timed out waiting for unkernel VM stop"))
            }
        };
        // Joining for teardown. A panicked worker has already stopped.
        let _ = handle.join();
        res
    }

    fn connect_kwtty_retry(&self, deadline: Instant) -> Result<VsockStream> {
        let mut last_err = None;
        loop {
            if let Some(ex) = self.exit_result() {
                bail!("unkernel exited before kwtty ready ({:?}: {})", ex.kind, ex.reason);
            }
            let now = Instant::now();
            if now >= deadline {
                bail!(
                    "kwtty on vsock:{TTY_PORT} did not become ready before timeout{}",
                    last_err.as_ref().map_or(String::new(), |e| format!(": {e:#}"))
                );
            }
            let attempt = deadline.saturating_duration_since(now).min(Duration::from_secs(2));
            match self.connect_vsock(TTY_PORT, attempt) {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    last_err = Some(err);
                    thread::sleep(
                        Duration::from_millis(50)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
            }
        }
    }
}

impl Drop for UnkernelVm {
    fn drop(&mut self) {
        // Drop has no caller to receive a teardown error.
        let _ = self.stop_inner(false);
    }
}

struct WasmCacheTarget {
    path: PathBuf,
    key: WasmCacheKey,
    used_cache: bool,
    saved: bool,
}

struct InitVmOutput {
    state_rc: Rc<RefCell<VmState>>,
    module: WasmModule,
    inst: WasmInstance,
    fingerprint: String,
    terminate: TerminateHandle,
    wasm_cache: Option<WasmCacheTarget>,
}

fn run_vm_thread(
    config: VmConfig,
    wake: Arc<WakeQueue>,
    exit_shared: Arc<Mutex<Option<ExitResult>>>,
    boot_tx: mpsc::Sender<Result<(String, TerminateHandle, bool)>>,
) {
    let init_res = init_vm(config, Arc::clone(&wake), Arc::clone(&exit_shared));
    let InitVmOutput { state_rc, module, inst, fingerprint, terminate, mut wasm_cache } =
        match init_res {
            Ok(v) => v,
            Err(err) => {
                // A closed channel means the receiver has gone.
                let _ = boot_tx.send(Err(err));
                return;
            }
        };
    let used_wasm_cache = wasm_cache.as_ref().is_some_and(|c| c.used_cache);

    if boot_tx.send(Ok((fingerprint, terminate, used_wasm_cache))).is_err() {
        // Caller dropped before receiving boot confirmation.
        let mut guard = state_rc.borrow_mut();
        let st = &mut *guard;
        st.record_exit(ExitResult {
            code: 0,
            kind: ExitKind::Stopped,
            reason: "boot caller dropped".into(),
        });
        // Release remaining mappings after the guest has stopped.
        let _ = st.dax.close_all(&st.mem, false);
        return;
    }

    // Start `_start` via `WebAssembly.promising`.
    {
        let st_done = Rc::downgrade(&state_rc);
        let start_res = inst.call_promising("_start", &[], move |outcome| {
            let Some(st_rc) = st_done.upgrade() else {
                return;
            };
            let mut st = st_rc.borrow_mut();
            match outcome {
                PromiseOutcome::StackDropped => {}
                PromiseOutcome::Fulfilled(_) => {
                    st.record_exit(ExitResult {
                        code: 255,
                        kind: ExitKind::Fatal,
                        reason: "_start returned unexpectedly".into(),
                    });
                }
                PromiseOutcome::Error(msg) => {
                    st.record_exit(ExitResult { code: 254, kind: ExitKind::Trap, reason: msg });
                }
            }
        });
        if let Err(err) = start_res {
            state_rc.borrow_mut().record_exit(ExitResult {
                code: 254,
                kind: ExitKind::Fatal,
                reason: format!("failed to call _start: {err}"),
            });
        }
    }

    // Main VM event loop.
    let mut cmds = Vec::new();
    let mut stop_reply: Option<(bool, mpsc::Sender<Result<Option<ExitResult>>>)> = None;
    let mut stop_commit_denied: Option<anyhow::Error> = None;
    let mut cache_save_thread: Option<thread::JoinHandle<bool>> = None;

    loop {
        // 1. Drain incoming host commands.
        cmds.clear();
        wake.drain(&mut cmds);
        for cmd in cmds.drain(..) {
            match cmd {
                VmCommand::VsockConnect { port, timeout, reply } => {
                    let mut st = state_rc.borrow_mut();
                    if st.vsock.start_connect(port, timeout, reply) {
                        st.raise_irq(IRQ_VSOCK);
                    }
                }
                VmCommand::VsockAction(action) => {
                    let mut st = state_rc.borrow_mut();
                    if st.vsock.handle_action(action) {
                        st.raise_irq(IRQ_VSOCK);
                    }
                }
                VmCommand::ShmRead { export_id, offset, dst_ptr, len, reply } => {
                    let st = state_rc.borrow();
                    let res = if st.exit_result.is_some() {
                        Err(io::Error::from_raw_os_error(libc::ECONNRESET))
                    } else {
                        let ram = st.ram();
                        // SAFETY: Caller in `UnkernelVm::shm_read_slice` blocks unconditionally on
                        // `reply` until we send and drop `reply` below, so `dst_ptr..dst_ptr+len`
                        // is exclusively borrowed and live for this call.
                        let dst =
                            unsafe { std::slice::from_raw_parts_mut(dst_ptr as *mut u8, len) };
                        st.shm.read_export(&ram, export_id, offset, dst)
                    };
                    // A closed channel means the receiver has gone.
                    let _ = reply.send(res);
                }
                VmCommand::ShmWrite { export_id, offset, src_ptr, len, reply } => {
                    let st = state_rc.borrow();
                    let res = if st.exit_result.is_some() {
                        Err(io::Error::from_raw_os_error(libc::ECONNRESET))
                    } else {
                        let ram = st.ram();
                        // SAFETY: Caller in `UnkernelVm::shm_write_slice` blocks unconditionally on
                        // `reply` until we send and drop `reply` below, so `src_ptr..src_ptr+len`
                        // is readable and live for this call.
                        let src = unsafe { std::slice::from_raw_parts(src_ptr as *const u8, len) };
                        st.shm.write_export(&ram, export_id, offset, src)
                    };
                    // A closed channel means the receiver has gone.
                    let _ = reply.send(res);
                }
                VmCommand::CommitDax { reply } => {
                    let mut guard = state_rc.borrow_mut();
                    let st = &mut *guard;
                    let res = if let Some(ex) = &st.exit_result {
                        Err(anyhow!(
                            "refusing DAX commit after guest exited ({:?}: {})",
                            ex.kind,
                            ex.reason
                        ))
                    } else {
                        st.dax.commit_all(&st.mem)
                    };
                    // A closed channel means the receiver has gone.
                    let _ = reply.send(res);
                }
                VmCommand::SaveWasmCache => {
                    if let Some(cache) = wasm_cache.as_mut()
                        && !cache.used_cache
                        && !cache.saved
                        && cache_save_thread.is_none()
                        // Compiled V8 artifacts live outside the simulation.
                        && !cache.path.exists()
                    {
                        match module.serialize() {
                            Ok(serialized) if !serialized.is_empty() => {
                                // Only `module.serialize()` needs the V8 isolate thread; move
                                // SHA-256 hashing, disk write, `sync_all`, and atomic rename to a
                                // helper thread so the guest does not stall on first-request boot.
                                let path = cache.path.clone();
                                let key = cache.key;
                                let v8_ver = v8_wasm::v8_version().to_owned();
                                match thread::Builder::new().name("wasm-cache-save".into()).spawn(
                                    move || {
                                        if let Err(err) =
                                            wasm_cache::save(&path, key, &v8_ver, &serialized)
                                        {
                                            log::warn!(
                                                "unkernel_host: failed to write wasm cache {}: {err}",
                                                path.display()
                                            );
                                            false
                                        } else {
                                            true
                                        }
                                    },
                                ) {
                                    Ok(handle) => {
                                        cache_save_thread = Some(handle);
                                    }
                                    Err(err) => {
                                        log::warn!(
                                            "unkernel_host: failed to spawn wasm cache writer thread: {err}"
                                        );
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                log::warn!("unkernel_host: failed to serialize wasm module: {err}");
                            }
                        }
                    }
                }
                VmCommand::Stop { commit_dax, reply } => {
                    let mut st = state_rc.borrow_mut();
                    let prior_exit = st.exit_result.clone();
                    st.record_exit(ExitResult {
                        code: 0,
                        kind: ExitKind::Stopped,
                        reason: "stopped by host".into(),
                    });
                    if let Some(ex) = prior_exit {
                        if commit_dax {
                            stop_commit_denied = Some(anyhow!(
                                "refusing DAX commit: guest exited before stop ({:?}: {})",
                                ex.kind,
                                ex.reason
                            ));
                        }
                        stop_reply = Some((false, reply));
                    } else {
                        stop_reply = Some((commit_dax, reply));
                    }
                }
            }
        }

        if stop_reply.is_some() {
            // Unwind suspended JSPI stacks cleanly without spawning new work or running timers.
            let iso = state_rc.borrow().iso.clone();
            iso.pump();
            break;
        }

        // 2. Spawn queued `ret_from_fork(prev, next)` stacks from `wasm_switch_to`.
        loop {
            let next_fork = state_rc.borrow_mut().pending_forks.pop_front();
            let Some((prev, next)) = next_fork else {
                break;
            };
            if state_rc.borrow().exit_result.is_some() {
                break;
            }
            let st_done = Rc::downgrade(&state_rc);
            if let Err(err) = inst.call_promising(
                "ret_from_fork",
                &[WasmVal::I64(prev), WasmVal::I64(next)],
                move |outcome| {
                    let Some(st_rc) = st_done.upgrade() else {
                        return;
                    };
                    let mut st = st_rc.borrow_mut();
                    match outcome {
                        PromiseOutcome::StackDropped => {}
                        PromiseOutcome::Fulfilled(_) => {
                            st.record_exit(ExitResult {
                                code: 255,
                                kind: ExitKind::Fatal,
                                reason: "task returned from ret_from_fork".into(),
                            });
                        }
                        PromiseOutcome::Error(msg) => {
                            st.record_exit(ExitResult {
                                code: 254,
                                kind: ExitKind::Trap,
                                reason: msg,
                            });
                        }
                    }
                },
            ) {
                state_rc.borrow_mut().record_exit(ExitResult {
                    code: 254,
                    kind: ExitKind::Fatal,
                    reason: format!("ret_from_fork failed: {err}"),
                });
                break;
            }
        }

        // 3. Resolve due `sched_yield` waiters (one host turn has now run).
        {
            let mut st = state_rc.borrow_mut();
            let exited = st.exit_result.is_some();
            while let Some(pid) = st.wasi.yield_waiters.pop_front() {
                if exited {
                    // The guest may have already discarded this promise's stack.
                    let _ = st.iso.reject_promise_stack_dropped(pid);
                } else {
                    // The guest may have already discarded this promise's stack.
                    let _ = st.iso.resolve_promise(pid, WasmVal::I32(ERRNO_SUCCESS));
                }
            }
        }

        // 4. Poll vsock timers and check pending `poll_oneoff` idle wait.
        let now = Instant::now();
        let vsock_deadline = {
            let mut st = state_rc.borrow_mut();
            let (queued, dl) = st.vsock.poll_timers(now);
            if queued {
                st.raise_irq(IRQ_VSOCK);
            }
            st.wake_idle_if_needed(now);
            dl
        };

        // 5. Pump V8 microtasks (runs Linux kernel until next JSPI suspension).
        let iso = state_rc.borrow().iso.clone();
        iso.pump();

        // 5b. Opportunistically reclaim clean private DAX pages off the fsync path (board 17007).
        if state_rc.borrow().exit_result.is_none() {
            let mut guard = state_rc.borrow_mut();
            let st = &mut *guard;
            if let Err(err) = st.dax.maybe_reclaim_all(&st.mem) {
                log::warn!("unkernel_host: DAX private-page reclaim failed: {err:#}");
            }
        }

        // 6. Exit once the kernel has stopped or exited.
        if state_rc.borrow().exit_result.is_some() {
            // One final pump so all `STACK_DROPPED` rejections finish unwinding.
            iso.pump();
            break;
        }

        // 7. Loop immediately if V8 queued more forks, yields, or wakes.
        let (has_work, next_deadline) = {
            let st = state_rc.borrow();
            let has_work = !st.pending_forks.is_empty()
                || !st.wasi.yield_waiters.is_empty()
                || st.pending_wake;
            let poll_dl = st.wasi.idle_wait.as_ref().and_then(|p| p.wake_at);
            let dl = match (poll_dl, vsock_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            (has_work, dl)
        };
        if has_work {
            continue;
        }

        // 8. Sleep until the next host command or timer deadline.
        wake.wait_until(next_deadline);
    }

    // Teardown: mark queue closed so any concurrent caller returns immediately, then close DAX
    // with the requested commit policy BEFORE dropping `inst` and `mem`.
    wake.close();
    let commit_on_close = stop_commit_denied.is_none()
        && stop_reply.as_ref().is_some_and(|(c, _)| *c)
        && state_rc.borrow().exit_result.as_ref().is_some_and(|ex| ex.kind == ExitKind::Stopped);
    let close_res = {
        let mut guard = state_rc.borrow_mut();
        let st = &mut *guard;
        st.dax.close_all(&st.mem, commit_on_close)
    };
    let final_exit = state_rc.borrow().exit_result.clone();
    if let Some(handle) = cache_save_thread.take() {
        // Wait for the background wasm-cache writer before VM thread exit so short-lived
        // sandboxes and tests observe the published cache file deterministically; mark `saved`
        // only when it succeeded so a transient failure still retries on clean teardown.
        if matches!(handle.join(), Ok(true))
            && let Some(cache) = wasm_cache.as_mut()
        {
            cache.saved = true;
        }
    }
    if let Some(cache) = wasm_cache
        && !cache.used_cache
        && !cache.saved
        && final_exit.as_ref().is_some_and(|ex| ex.kind == ExitKind::Stopped)
    {
        match module.serialize() {
            Ok(serialized) if !serialized.is_empty() => {
                if let Err(err) =
                    wasm_cache::save(&cache.path, cache.key, v8_wasm::v8_version(), &serialized)
                {
                    log::warn!(
                        "unkernel_host: failed to write wasm cache {}: {err}",
                        cache.path.display()
                    );
                }
            }
            Ok(_) => {}
            Err(err) => {
                log::warn!("unkernel_host: failed to serialize wasm module: {err}");
            }
        }
    }
    drop(inst);
    drop(module);
    drop(state_rc);

    if let Some((_, reply)) = stop_reply {
        let outcome = if let Some(denied) = stop_commit_denied {
            Err(denied)
        } else {
            close_res.map(|()| final_exit)
        };
        // A closed channel means the receiver has gone.
        let _ = reply.send(outcome);
    }
}

fn init_vm(
    config: VmConfig,
    wake: Arc<WakeQueue>,
    exit_shared: Arc<Mutex<Option<ExitResult>>>,
) -> Result<InitVmOutput> {
    // Tier up hot Wasm functions (`unkernel` VFS/FS/`kwemu` + `WasmJitPool` blocks) and host
    // import wrappers (`kwblk`, `kwvsock`, `clock_time_get`) quickly to TurboFan while retaining
    // Liftoff's `call_indirect` type feedback (avoiding V8's default 13 MB bytecode budget).
    v8_wasm::init(Some("--wasm-tiering-budget=1000 --wasm-wrapper-tiering-budget=10"))
        .context("initializing V8 flags")?;
    let iso = Isolate::new().context("creating V8 isolate")?;
    let terminate = iso.terminate_handle();
    let (module, wasm_cache) = match config.wasm_cache {
        Some(cache_path) => {
            let key = WasmCacheKey::from_wire_bytes(&config.kernel_wasm);
            let v8_ver = v8_wasm::v8_version();
            if let Some(cached_bytes) = wasm_cache::load(&cache_path, key, v8_ver) {
                let (m, used_cache) = iso
                    .deserialize_or_compile_module(&config.kernel_wasm, &cached_bytes)
                    .context("deserializing or compiling unkernel.wasm")?;
                (m, Some(WasmCacheTarget { path: cache_path, key, used_cache, saved: false }))
            } else {
                let m =
                    iso.compile_module(&config.kernel_wasm).context("compiling unkernel.wasm")?;
                (
                    m,
                    Some(WasmCacheTarget {
                        path: cache_path,
                        key,
                        used_cache: false,
                        saved: false,
                    }),
                )
            }
        }
        None => {
            let m = iso.compile_module(&config.kernel_wasm).context("compiling unkernel.wasm")?;
            (m, None)
        }
    };

    let imports_list = module.imports().context("inspecting kernel imports")?;
    ensure!(
        imports_list.iter().any(|i| i.kind == ImportKind::Memory),
        "unkernel.wasm must import its linear memory"
    );

    let block = BlockHost::new(config.block);
    let mut dax = DaxHost::new(config.dax)?;
    if dax.enabled() {
        for req in DAX_REQUIRED_IMPORTS {
            ensure!(
                imports_list.iter().any(|i| i.module == "unkernel" && i.name == *req),
                "DAX devices require a kwdax-capable kernel (missing import unkernel.{req})"
            );
        }
    }

    let parsed_imports = parse_wasm_imports(&config.kernel_wasm);
    let (memory64, shared_memory) = detect_memory_features(&module, dax.enabled())?;
    let ram_bytes = crate::dax::align_up(config.memory_mib * 1024 * 1024, WASM_PAGE_SIZE);
    let total_bytes = if dax.enabled() { dax.required_bytes(ram_bytes)? } else { ram_bytes };
    let total_pages = total_bytes / WASM_PAGE_SIZE;
    if let Some(mem_lim) = parsed_imports.memory_limits
        && let Some(max_pages) = mem_lim.max_pages
        && total_pages > max_pages
    {
        bail!(
            "unkernel.wasm declares a linear-memory maximum of {} GiB ({max_pages} pages), which is too small for the requested {} GiB ({total_pages} pages; guest RAM + DAX window); rebuild the DAX kernel with `bazel build //gpl:unkernel-vmlinux-dax` (supports up to 1 TiB)",
            max_pages.saturating_mul(WASM_PAGE_SIZE) / (1024 * 1024 * 1024),
            total_bytes.div_ceil(1024 * 1024 * 1024),
        );
    }

    let mem = if dax.enabled() {
        match dax.create_memory(&iso, ram_bytes, total_bytes, shared_memory)? {
            Some(m) => m,
            None => {
                let pages = total_bytes / WASM_PAGE_SIZE;
                iso.new_memory(pages, pages, memory64, shared_memory)
                    .context("allocating memory64 for DAX")?
            }
        }
    } else {
        let pages = total_bytes / WASM_PAGE_SIZE;
        iso.new_memory(pages, pages, memory64, shared_memory)
            .context("allocating kernel linear memory")?
    };

    // Bundled initrd & cmdline custom sections if not overridden.
    let initrd = match config.initrd {
        Some(bytes) => Some(Arc::<[u8]>::from(bytes)),
        None => {
            module.custom_sections("unkernel.initrd")?.into_iter().next().map(Arc::<[u8]>::from)
        }
    };
    let mut cmdline = match config.cmdline {
        Some(c) => c,
        None => module
            .custom_sections("unkernel.cmdline")?
            .into_iter()
            .next()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default(),
    };
    if dax.enabled() {
        cmdline = apply_dax_mem_limit(&cmdline, ram_bytes)?;
    }

    let mut wasi_files: HashMap<String, Arc<[u8]>> = HashMap::new();
    if let Some(bytes) = initrd {
        if !bytes.is_empty() {
            wasi_files.insert("initrd".to_string(), bytes);
        }
    }
    let wasi_args = if cmdline.is_empty() {
        vec!["vmlinux".to_string()]
    } else {
        vec!["vmlinux".to_string(), cmdline]
    };
    let wasi = WasiHost::new(wasi_args, wasi_files, config.console_sink);
    let jit = JitHost::new(&iso, config.jit, memory64, shared_memory);

    let wake_for_vsock = Arc::clone(&wake);
    let vsock_notify: VsockNotifyFn = Arc::new(move |action| {
        wake_for_vsock.push(VmCommand::VsockAction(action));
    });
    let vsock = VsockHost::new(config.vsock, vsock_notify).with_buf_alloc(config.vsock_buf_alloc);
    let shm = ShmHost::new(config.shm);

    let state_rc = Rc::new(RefCell::new(VmState {
        iso: iso.clone(),
        mem,
        ram_bytes,
        shared_memory,
        irq_addr: None,
        init_flag_addr: 0,
        wasi,
        dax,
        block,
        jit,
        vsock,
        shm,
        resumers: HashMap::new(),
        pending_forks: VecDeque::new(),
        pending_wake: false,
        exit_result: None,
        exit_shared,
    }));

    let mut imports = iso.new_imports().context("creating Wasm imports")?;
    let mut registered: HashSet<(String, String)> = HashSet::new();

    {
        let st = state_rc.borrow();
        imports.add_memory("env", "memory", &st.mem)?;
        registered.insert(("env".into(), "memory".into()));
    }

    register_wasi_imports(&mut imports, &state_rc, &mut registered)?;
    register_unkernel_imports(&mut imports, &state_rc, &mut registered)?;

    let import_ret_types = parsed_imports.fn_return_types;
    // Register -ENODEV stubs for unused optional device drivers (GPU, audio, USB, etc.),
    // matching each import's declared Wasm return type (i32 vs i64).
    for imp in &imports_list {
        if imp.kind != ImportKind::Function {
            continue;
        }
        if registered.contains(&(imp.module.clone(), imp.name.clone())) {
            continue;
        }
        let ret_ty =
            import_ret_types.get(&(imp.module.clone(), imp.name.clone())).copied().flatten();
        if imp.module == "unkernel"
            && imp.name.starts_with("wasm_driver_")
            && (imp.name.ends_with("_init") || imp.name.ends_with("_info"))
        {
            let val = match ret_ty {
                Some(0x7e) => WasmVal::I64(-i64::from(ENODEV)),
                Some(0x7f) => WasmVal::I32(-ENODEV),
                None => WasmVal::Void,
                _ => WasmVal::I32(-ENODEV),
            };
            imports.add_sync_fn(&imp.module, &imp.name, move |_| Ok(val))?;
        } else if imp.module == "unkernel" && imp.name.starts_with("wasm_driver_net_") {
            let val = if ret_ty == Some(0x7e) { WasmVal::I64(0) } else { WasmVal::I32(0) };
            imports.add_sync_fn(&imp.module, &imp.name, move |_| Ok(val))?;
        } else {
            let full = format!("{}.{}", imp.module, imp.name);
            imports.add_sync_fn(&imp.module, &imp.name, move |_| {
                Err(format!("unresolved kernel import {full} called"))
            })?;
        }
        registered.insert((imp.module.clone(), imp.name.clone()));
    }

    let inst = iso.instantiate(&module, &imports).context("instantiating unkernel.wasm")?;

    let irq_addr = inst
        .global_u64("wasm_host_irqs")
        .ok_or_else(|| anyhow!("unkernel.wasm missing export wasm_host_irqs"))?
        as usize;
    let init_flag_addr = inst.global_u64("__wasm_init_memory_flag").unwrap_or(0);
    let kernel_end =
        inst.global_u64("_end").or_else(|| inst.global_u64("__heap_base")).unwrap_or(0);

    let fingerprint = {
        let mut st = state_rc.borrow_mut();
        st.irq_addr = Some(irq_addr);
        st.init_flag_addr = init_flag_addr;
        let fp = inst
            .global_u64("linux_banner")
            .map(|addr| st.ram().read_cstr(addr as usize, 512).trim().to_string())
            .unwrap_or_default();

        if st.dax.enabled() {
            let min_ram = crate::dax::align_up(kernel_end, 4096) + 32 * 1024 * 1024;
            ensure!(
                st.ram_bytes >= min_ram,
                "not enough guest RAM for DAX kernel (have {} MiB, need >= {} MiB)",
                st.ram_bytes / (1024 * 1024),
                min_ram.div_ceil(1024 * 1024)
            );
        }

        let mem_ptr = &raw const st.mem;
        let ram_bytes = st.ram_bytes;
        // SAFETY: `st.mem` is distinct from `st.jit` and `st.dax` inside `st`.
        unsafe {
            st.jit.attach(&inst, &*mem_ptr);
            if st.dax.enabled() {
                st.dax.attach_all(&*mem_ptr, ram_bytes)?;
            }
        }
        fp
    };

    Ok(InitVmOutput { state_rc, module, inst, fingerprint, terminate, wasm_cache })
}

fn detect_memory_features(
    module: &v8_wasm::WasmModule,
    require_mem64: bool,
) -> Result<(bool, bool)> {
    let mut mem64 = require_mem64;
    let mut shared = false;
    if let Ok(sections) = module.custom_sections("target_features") {
        for sec in sections {
            parse_target_features(&sec, &mut mem64, &mut shared);
        }
    }
    Ok((mem64, shared))
}

fn parse_target_features(bytes: &[u8], mem64: &mut bool, shared: &mut bool) {
    let mut pos = 0usize;
    let Some(count) = read_uleb(bytes, &mut pos) else {
        return;
    };
    for _ in 0..count {
        if pos >= bytes.len() {
            break;
        }
        let prefix = bytes[pos];
        pos += 1;
        let Some(len) = read_uleb(bytes, &mut pos) else {
            break;
        };
        let end = pos.saturating_add(len as usize);
        if end > bytes.len() {
            break;
        }
        let name = &bytes[pos..end];
        pos = end;
        if prefix == b'+' {
            if name == b"memory64" {
                *mem64 = true;
            } else if name == b"atomics" {
                *shared = true;
            }
        }
    }
}

fn read_uleb(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WasmMemoryImportLimits {
    min_pages: u64,
    max_pages: Option<u64>,
    memory64: bool,
    shared: bool,
}

#[derive(Default)]
struct ParsedWasmImports {
    fn_return_types: HashMap<(String, String), Option<u8>>,
    memory_limits: Option<WasmMemoryImportLimits>,
}

fn read_limits(bytes: &[u8], pos: &mut usize) -> Option<WasmMemoryImportLimits> {
    let flags = *bytes.get(*pos)?;
    *pos += 1;
    let has_max = (flags & 0x01) != 0;
    let shared = (flags & 0x02) != 0;
    let memory64 = (flags & 0x04) != 0;
    let min_pages = read_uleb(bytes, pos)?;
    let max_pages = if has_max { Some(read_uleb(bytes, pos)?) } else { None };
    Some(WasmMemoryImportLimits { min_pages, max_pages, memory64, shared })
}

/// Parses the Wasm Type (1) and Import (2) sections to extract each imported function's first
/// result valtype (`0x7f` = i32, `0x7e` = i64, `None` = void) and the declared limits of the
/// `"env"."memory"` import (board 17016).
fn parse_wasm_imports(wasm: &[u8]) -> ParsedWasmImports {
    let mut out = ParsedWasmImports::default();
    if wasm.len() < 8 || &wasm[0..4] != b"\0asm" {
        return out;
    }
    let mut types: Vec<Option<u8>> = Vec::new();
    let mut pos = 8usize;
    while pos < wasm.len() {
        let sec_id = wasm[pos];
        pos += 1;
        // An invalid section length or count stops the module scan.
        let Some(sec_len) = read_uleb(wasm, &mut pos).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let Some(sec_end) = pos.checked_add(sec_len) else {
            break;
        };
        if sec_end > wasm.len() {
            break;
        }
        let sec = &wasm[pos..sec_end];
        pos = sec_end;

        if sec_id == 1 {
            let mut p = 0usize;
            // An invalid section length or count stops the module scan.
            let Some(count) = read_uleb(sec, &mut p).and_then(|v| usize::try_from(v).ok()) else {
                break;
            };
            for _ in 0..count {
                if sec.get(p) != Some(&0x60) {
                    types.push(None);
                    break;
                }
                p += 1;
                // An invalid section length or count stops the module scan.
                let Some(nparams) = read_uleb(sec, &mut p).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                p = p.saturating_add(nparams);
                // An invalid section length or count stops the module scan.
                let Some(nresults) = read_uleb(sec, &mut p).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let first_res = if nresults > 0 { sec.get(p).copied() } else { None };
                p = p.saturating_add(nresults);
                types.push(first_res);
            }
        } else if sec_id == 2 {
            let mut p = 0usize;
            // An invalid section length or count stops the module scan.
            let Some(count) = read_uleb(sec, &mut p).and_then(|v| usize::try_from(v).ok()) else {
                break;
            };
            for _ in 0..count {
                // An invalid section length or count stops the module scan.
                let Some(mlen) = read_uleb(sec, &mut p).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(mbytes) = sec.get(p..p.saturating_add(mlen)) else {
                    break;
                };
                p += mlen;
                // An invalid section length or count stops the module scan.
                let Some(nlen) = read_uleb(sec, &mut p).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(nbytes) = sec.get(p..p.saturating_add(nlen)) else {
                    break;
                };
                p += nlen;
                let Some(&kind) = sec.get(p) else {
                    break;
                };
                p += 1;
                match kind {
                    0 => {
                        let Some(ty_idx) =
                            // An invalid section length or count stops the module scan.
                            read_uleb(sec, &mut p).and_then(|v| usize::try_from(v).ok())
                        else {
                            break;
                        };
                        let ret_ty = types.get(ty_idx).copied().flatten();
                        out.fn_return_types.insert(
                            (
                                String::from_utf8_lossy(mbytes).into_owned(),
                                String::from_utf8_lossy(nbytes).into_owned(),
                            ),
                            ret_ty,
                        );
                    }
                    1 => {
                        p = p.saturating_add(1);
                        if read_limits(sec, &mut p).is_none() {
                            break;
                        }
                    }
                    2 => {
                        let Some(lim) = read_limits(sec, &mut p) else {
                            break;
                        };
                        if mbytes == b"env" && nbytes == b"memory" {
                            out.memory_limits = Some(lim);
                        }
                    }
                    3 => {
                        p = p.saturating_add(2);
                    }
                    4 => {
                        p = p.saturating_add(1);
                        if read_uleb(sec, &mut p).is_none() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            break;
        }
    }
    out
}

fn register_wasi_imports(
    imports: &mut v8_wasm::Imports,
    state_rc: &Rc<RefCell<VmState>>,
    registered: &mut HashSet<(String, String)>,
) -> Result<()> {
    const MOD: &str = "wasi_snapshot_preview1";

    macro_rules! sync_wasi {
        ($name:expr, |$st:ident, $args:ident| $body:expr) => {{
            let s = Rc::downgrade(state_rc);
            imports.add_sync_fn(MOD, $name, move |$args| {
                let Some(s) = s.upgrade() else {
                    return Err("VM state dropped".to_owned());
                };
                let mut guard = s.borrow_mut();
                let $st = &mut *guard;
                Ok(WasmVal::I32($body))
            })?;
            registered.insert((MOD.into(), $name.into()));
        }};
    }

    sync_wasi!("args_sizes_get", |st, a| {
        let ram = st.ram();
        st.wasi.args_sizes_get(&ram, a[0].as_u32() as usize, a[1].as_u32() as usize)
    });
    sync_wasi!("args_get", |st, a| {
        let ram = st.ram();
        st.wasi.args_get(&ram, a[0].as_u32() as usize, a[1].as_u32() as usize)
    });
    sync_wasi!("clock_time_get", |st, a| {
        let ram = st.ram();
        st.wasi.clock_time_get(&ram, a[0].as_u32(), a[2].as_u32() as usize)
    });
    sync_wasi!("random_get", |st, a| {
        let ram = st.ram();
        st.wasi.random_get(&ram, a[0].as_u32() as usize, a[1].as_u32() as usize)
    });
    sync_wasi!("fd_write", |st, a| {
        let ram = st.ram();
        st.wasi.fd_write(
            &ram,
            a[0].as_u32(),
            a[1].as_u32() as usize,
            a[2].as_u32() as usize,
            a[3].as_u32() as usize,
        )
    });
    sync_wasi!("fd_read", |st, a| {
        let ram = st.ram();
        st.wasi.fd_read(
            &ram,
            a[0].as_u32(),
            a[1].as_u32() as usize,
            a[2].as_u32() as usize,
            a[3].as_u32() as usize,
        )
    });
    sync_wasi!("fd_close", |st, a| st.wasi.fd_close(a[0].as_u32()));
    sync_wasi!("fd_filestat_get", |st, a| {
        let ram = st.ram();
        st.wasi.fd_filestat_get(&ram, a[0].as_u32(), a[1].as_u32() as usize)
    });
    sync_wasi!("fd_prestat_get", |st, a| {
        let ram = st.ram();
        st.wasi.fd_prestat_get(&ram, a[0].as_u32(), a[1].as_u32() as usize)
    });
    sync_wasi!("fd_prestat_dir_name", |st, a| {
        let ram = st.ram();
        st.wasi.fd_prestat_dir_name(
            &ram,
            a[0].as_u32(),
            a[1].as_u32() as usize,
            a[2].as_u32() as usize,
        )
    });
    sync_wasi!("path_open", |st, a| {
        let ram = st.ram();
        st.wasi.path_open(
            &ram,
            a[0].as_u32(),
            a[2].as_u32() as usize,
            a[3].as_u32() as usize,
            a[4].as_u32(),
            a[8].as_u32() as usize,
        )
    });

    // Suspending WASI imports: poll_oneoff, sched_yield, proc_exit.
    {
        let s = Rc::downgrade(state_rc);
        imports.add_suspending_fn(MOD, "poll_oneoff", move |pid, a| {
            let Some(s) = s.upgrade() else {
                return Err("VM state dropped".to_owned());
            };
            let mut st = s.borrow_mut();
            if st.exit_result.is_some() {
                // The guest may have already discarded this promise's stack.
                let _ = st.iso.reject_promise_stack_dropped(pid);
                return Ok(());
            }
            let ram = st.ram();
            if let Some(rc) = st.wasi.poll_oneoff(
                &ram,
                pid,
                a[0].as_u32() as usize,
                a[1].as_u32() as usize,
                a[2].as_u32() as usize,
                a[3].as_u32() as usize,
            ) {
                // The guest may have already discarded this promise's stack.
                let _ = st.iso.resolve_promise(pid, WasmVal::I32(rc));
            }
            Ok(())
        })?;
        registered.insert((MOD.into(), "poll_oneoff".into()));
    }
    {
        let s = Rc::downgrade(state_rc);
        imports.add_suspending_fn(MOD, "sched_yield", move |pid, _| {
            let Some(s) = s.upgrade() else {
                return Err("VM state dropped".to_owned());
            };
            let mut st = s.borrow_mut();
            if st.exit_result.is_some() {
                // The guest may have already discarded this promise's stack.
                let _ = st.iso.reject_promise_stack_dropped(pid);
            } else {
                st.wasi.yields = st.wasi.yields.saturating_add(1);
                st.wasi.yield_waiters.push_back(pid);
            }
            Ok(())
        })?;
        registered.insert((MOD.into(), "sched_yield".into()));
    }
    {
        let s = Rc::downgrade(state_rc);
        imports.add_suspending_fn(MOD, "proc_exit", move |pid, a| {
            let Some(s) = s.upgrade() else {
                return Err("VM state dropped".to_owned());
            };
            let mut st = s.borrow_mut();
            let code = a.first().copied().unwrap_or(WasmVal::I32(0)).as_u32();
            let res = if code == EXIT_PANIC {
                let msg = st.wasi.stderr_tail().to_string();
                ExitResult { code, kind: ExitKind::Panic, reason: format!("panic: {msg}") }
            } else {
                ExitResult { code, kind: ExitKind::Halt, reason: "halt".into() }
            };
            st.record_exit(res);
            // The guest may have already discarded this promise's stack.
            let _ = st.iso.reject_promise_stack_dropped(pid);
            Ok(())
        })?;
        registered.insert((MOD.into(), "proc_exit".into()));
    }

    Ok(())
}

fn register_unkernel_imports(
    imports: &mut v8_wasm::Imports,
    state_rc: &Rc<RefCell<VmState>>,
    registered: &mut HashSet<(String, String)>,
) -> Result<()> {
    const MOD: &str = "unkernel";

    macro_rules! reg_sync {
        ($name:expr, |$st:ident, $args:ident| $body:expr) => {{
            let s = Rc::downgrade(state_rc);
            imports.add_sync_fn(MOD, $name, move |$args| {
                let Some(s) = s.upgrade() else {
                    return Err("VM state dropped".to_owned());
                };
                let mut guard = s.borrow_mut();
                let $st = &mut *guard;
                Ok($body)
            })?;
            registered.insert((MOD.into(), $name.into()));
        }};
    }

    reg_sync!("wasm_dump_stacktrace", |st, a| {
        let buf_ptr = a[0].as_u64() as usize;
        let max_len = a[1].as_u64() as usize;
        if max_len > 0 {
            let trace = st.iso.capture_stacktrace();
            let ram = st.ram();
            let n = trace.len().min(max_len - 1);
            // Trace output is optional if the guest supplied no writable buffer.
            let _ = ram.write_bytes(buf_ptr, &trace.as_bytes()[..n]);
            // Trace output is optional if the guest supplied no writable buffer.
            let _ = ram.write_u8(buf_ptr + n, 0);
        }
        WasmVal::Void
    });
    reg_sync!("wasm_driver_console_size", |_st, _a| WasmVal::I32(0));
    reg_sync!("wasm_init_flag", |st, _a| WasmVal::I64(st.init_flag_addr as i64));
    reg_sync!("wasm_cpu_count", |_st, _a| WasmVal::I32(1));
    reg_sync!("wasm_cpu_start", |_st, _a| WasmVal::I32(-ENOSYS));
    reg_sync!("wasm_stack_drop", |st, a| {
        let task = a[0].as_i64();
        if let Some(pid) = st.resumers.remove(&task) {
            // The guest may have already discarded this promise's stack.
            let _ = st.iso.reject_promise_stack_dropped(pid);
        }
        WasmVal::Void
    });

    // Suspending: wasm_switch_to & wasm_snapshot_point.
    {
        let s = Rc::downgrade(state_rc);
        imports.add_suspending_fn(MOD, "wasm_switch_to", move |pid, a| {
            let Some(s) = s.upgrade() else {
                return Err("VM state dropped".to_owned());
            };
            let mut st = s.borrow_mut();
            if st.exit_result.is_some() {
                // The guest may have already discarded this promise's stack.
                let _ = st.iso.reject_promise_stack_dropped(pid);
                return Ok(());
            }
            let prev = a[0].as_i64();
            let next = a[1].as_i64();
            let is_new = a[2].as_i32() != 0;
            let prev_dead = a[3].as_i32() != 0;

            if prev_dead {
                // The guest may have already discarded this promise's stack.
                let _ = st.iso.reject_promise_stack_dropped(pid);
            } else {
                st.resumers.insert(prev, pid);
            }

            if is_new {
                if let Some(old) = st.resumers.remove(&next) {
                    // The guest may have already discarded this promise's stack.
                    let _ = st.iso.reject_promise_stack_dropped(old);
                }
                st.pending_forks.push_back((prev, next));
            } else if let Some(resume_pid) = st.resumers.remove(&next) {
                // The guest may have already discarded this promise's stack.
                let _ = st.iso.resolve_promise(resume_pid, WasmVal::I64(prev));
            } else {
                st.record_exit(ExitResult {
                    code: 255,
                    kind: ExitKind::Fatal,
                    reason: format!("wasm_switch_to unknown task {next:#x}"),
                });
            }
            Ok(())
        })?;
        registered.insert((MOD.into(), "wasm_switch_to".into()));
    }
    {
        let s = Rc::downgrade(state_rc);
        imports.add_suspending_fn(MOD, "wasm_snapshot_point", move |pid, _| {
            let Some(s) = s.upgrade() else {
                return Err("VM state dropped".to_owned());
            };
            let st = s.borrow();
            // The guest may have already discarded this promise's stack.
            let _ = st.iso.resolve_promise(pid, WasmVal::Void);
            Ok(())
        })?;
        registered.insert((MOD.into(), "wasm_snapshot_point".into()));
    }

    // kwblk imports (`/dev/wda`, `/dev/wdb`, ...).
    reg_sync!("wasm_driver_block_info", |st, a| {
        let ram = st.ram();
        WasmVal::I32(st.block.driver_info(&ram, a[0].as_u32(), a[1].as_u64() as usize))
    });
    reg_sync!("wasm_driver_block_submit", |st, a| {
        let mut ram = st.ram();
        WasmVal::I32(st.block.driver_submit(&mut ram, a[0].as_u64() as usize))
    });
    reg_sync!("wasm_driver_block_reap", |st, _a| WasmVal::I64(st.block.driver_reap()));

    // kwdax imports.
    reg_sync!("wasm_driver_dax_info", |st, a| {
        let ram = st.ram();
        WasmVal::I32(st.dax.driver_info(&ram, a[0].as_u32(), a[1].as_u64() as usize))
    });
    reg_sync!("wasm_driver_dax_commit", |st, a| {
        let idx = a[0].as_u32();
        let mem_ptr = &raw const st.mem;
        // SAFETY: `st.mem` is distinct from `st.dax` inside `st`.
        let rc = unsafe { st.dax.driver_commit(&*mem_ptr, idx) };
        WasmVal::I32(rc)
    });
    reg_sync!("wasm_driver_dax_unmap", |st, a| {
        let idx = a[0].as_u32();
        let off = a[1].as_u64();
        let len = a[2].as_u64();
        let mem_ptr = &raw const st.mem;
        // SAFETY: `st.mem` is distinct from `st.dax` inside `st`.
        let rc = unsafe { st.dax.driver_unmap(&*mem_ptr, idx, off, len) };
        WasmVal::I32(rc)
    });
    reg_sync!("wasm_driver_dax_reap", |st, _a| WasmVal::I32(st.dax.driver_reap()));
    reg_sync!("wasm_driver_dax_changed", |st, _a| {
        let mask = st.dax.driver_changed();
        if mask != 0 {
            st.raise_irq(IRQ_DAX);
        }
        WasmVal::I32(mask)
    });

    // kwemu JIT imports.
    reg_sync!("kw_host_jit_caps", |st, _a| WasmVal::I32(st.jit.caps()));
    reg_sync!("kw_host_jit_compile", |st, a| {
        let ram = st.ram();
        let rc = st.jit.compile(&ram, a[0].as_u64(), a[1].as_u64(), a[2].as_u32());
        WasmVal::I32(rc)
    });
    reg_sync!("kw_host_jit_free", |st, a| {
        st.jit.free(a[0].as_u32());
        WasmVal::Void
    });

    // kwvsock imports.
    reg_sync!("wasm_driver_vsock_init", |st, a| {
        WasmVal::I32(st.vsock.driver_init(a[0].as_u32(), a[1].as_u32()))
    });
    reg_sync!("wasm_driver_vsock_send", |st, a| {
        let ram = st.ram();
        let (rc, need_irq) = st.vsock.driver_send(
            &ram,
            a[0].as_u64() as usize,
            a[1].as_u64() as usize,
            a[2].as_u32() as usize,
        );
        if need_irq {
            st.raise_irq(IRQ_VSOCK);
        }
        WasmVal::I32(rc)
    });
    reg_sync!("wasm_driver_vsock_keep", |_st, _a| WasmVal::I32(0));
    reg_sync!("wasm_driver_vsock_rx_len", |st, _a| WasmVal::I32(st.vsock.driver_rx_len()));
    reg_sync!("wasm_driver_vsock_recv", |st, a| {
        let ram = st.ram();
        WasmVal::I32(st.vsock.driver_recv(&ram, a[0].as_u64() as usize, a[1].as_u32() as usize))
    });

    // kwshm imports (`/dev/kwshm`).
    reg_sync!("wasm_driver_shm_init", |st, a| WasmVal::I32(st.shm.driver_init(a[0].as_u32())));
    reg_sync!("wasm_driver_shm_request", |st, _a| WasmVal::I32(st.shm.driver_request() as i32));
    reg_sync!("wasm_driver_shm_attach", |st, a| {
        let ram = st.ram();
        // Void Wasm host import: invalid guest attach calls are refused inside driver_attach.
        let _ = st.shm.driver_attach(
            &ram,
            a[0].as_u32(),
            a[1].as_u32(),
            a[2].as_u32(),
            a[3].as_u64(),
            a[4].as_u64() as usize,
            a[5].as_u32(),
        );
        WasmVal::Void
    });
    reg_sync!("wasm_driver_shm_detach", |st, a| {
        st.shm.driver_detach(a[0].as_u32());
        WasmVal::Void
    });
    reg_sync!("wasm_driver_shm_reply", |st, a| {
        st.shm.driver_reply(a[0].as_u32(), a[1].as_i32());
        WasmVal::Void
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_uleb(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn build_wasm_with_memory_import(flags: u8, min_pages: u64, max_pages: Option<u64>) -> Vec<u8> {
        let mut import_sec = Vec::new();
        // 1 import: "env"."memory" (kind = 2)
        encode_uleb(1, &mut import_sec);
        encode_uleb(3, &mut import_sec);
        import_sec.extend_from_slice(b"env");
        encode_uleb(6, &mut import_sec);
        import_sec.extend_from_slice(b"memory");
        import_sec.push(2);
        import_sec.push(flags);
        encode_uleb(min_pages, &mut import_sec);
        if let Some(max) = max_pages {
            encode_uleb(max, &mut import_sec);
        }

        let mut wasm = Vec::new();
        wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");
        wasm.push(2); // Import section ID
        encode_uleb(import_sec.len() as u64, &mut wasm);
        wasm.extend_from_slice(&import_sec);
        wasm
    }

    #[test]
    fn parse_wasm_imports_extracts_memory64_limits_and_handles_truncation() {
        // Legacy 16 GiB cap (262,144 pages, memory64 + has_max = 0x05).
        let wasm_16g = build_wasm_with_memory_import(0x05, 4096, Some(262_144));
        let parsed = parse_wasm_imports(&wasm_16g);
        assert_eq!(
            parsed.memory_limits,
            Some(WasmMemoryImportLimits {
                min_pages: 4096,
                max_pages: Some(262_144),
                memory64: true,
                shared: false,
            })
        );

        // 1 TiB cap (16,777,216 pages, memory64 + has_max = 0x05).
        let wasm_1t = build_wasm_with_memory_import(0x05, 4096, Some(16_777_216));
        let parsed = parse_wasm_imports(&wasm_1t);
        assert_eq!(
            parsed.memory_limits,
            Some(WasmMemoryImportLimits {
                min_pages: 4096,
                max_pages: Some(16_777_216),
                memory64: true,
                shared: false,
            })
        );

        // Unbounded memory64 import (flags = 0x04).
        let wasm_unbounded = build_wasm_with_memory_import(0x04, 16, None);
        let parsed = parse_wasm_imports(&wasm_unbounded);
        assert_eq!(
            parsed.memory_limits,
            Some(WasmMemoryImportLimits {
                min_pages: 16,
                max_pages: None,
                memory64: true,
                shared: false,
            })
        );

        // Every prefix truncation of a valid module must fail safely without panicking.
        for cut in 0..wasm_1t.len() {
            let _ = parse_wasm_imports(&wasm_1t[..cut]);
        }
    }
}
