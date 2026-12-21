// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Optional in-process C FFI backend linking `unkernel`'s `libunkernel_w2c.a` static archive
//! (`unkernel_w2c.h`).
//!
//! Enabled only when compiled with the `w2c_lib` feature (kept off by default so standard
//! BSD-3-Clause builds do not link GPL-2.0 guest kernel code; prefer [`crate::W2cProcessVm`]
//! whenever a standalone helper binary is available for full two-layer OS process + Seatbelt /
//! seccomp-bpf isolation and GPL-2.0 process separation).
//!
//! Useful when embedding arbitrary [`BlockDisk`] callbacks (such as `CladefsCellBacking` or
//! FSKit `FSBlockDeviceResource`) in-process without JIT / `MAP_JIT`.

use crate::ExitResult;
use crate::block::BlockDisk;
use crate::dax::DaxDevice;
use crate::vsock::VsockStream;
use crate::wasi::ConsoleSink;
use anyhow::Result;
use std::os::fd::OwnedFd;
use std::time::Duration;

/// Configuration for booting an in-process `libunkernel_w2c.a` / `libunkernel_dax_w2c.a` VM.
pub struct W2cLibConfig {
    /// Optional Linux kernel command line override (the fused guest program's arguments after its
    /// `--`).
    pub cmdline: Option<String>,
    /// Linear memory size in MiB (default: 128, minimum: 64).
    pub memory_mib: u64,
    /// Attached host block devices (`/dev/wda`, `/dev/wdb`, ...).
    pub disks: Vec<Box<dyn BlockDisk>>,
    /// Attached host zero-copy `kwdax` devices (`/dev/kwdax0`, ...).
    pub dax: Vec<Box<dyn DaxDevice>>,
    /// Enable in-process `AF_VSOCK` (`kwvsock`) host multiplexer. Defaults to `true`.
    /// Ignored when `raw_vsock_fd` is set.
    pub vsock: bool,
    /// Optional raw framed vsock socketpair FD (4-byte LE length + 44-byte virtio_vsock_hdr +
    /// payload) bridged directly to `kwvsock` without an in-process `VsockHost` (used by
    /// standalone subprocess helpers such as `cladefs-unkernel-dax`).
    pub raw_vsock_fd: Option<OwnedFd>,
    /// Optional guest console output callback.
    pub console_sink: Option<ConsoleSink>,
    /// The CPUs the guest may bring up, each a thread of this process (default 1).
    pub cpus: u32,
}

impl W2cLibConfig {
    pub fn new() -> Self {
        Self {
            cmdline: None,
            memory_mib: 128,
            disks: Vec::new(),
            dax: Vec::new(),
            vsock: true,
            raw_vsock_fd: None,
            console_sink: None,
            cpus: 1,
        }
    }
}

impl Default for W2cLibConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if `libunkernel_w2c.a` is linked into this binary (`feature = "w2c_lib"`).
pub const fn is_available() -> bool {
    cfg!(feature = "w2c_lib")
}

#[cfg(feature = "w2c_lib")]
mod imp {
    use super::*;
    use crate::ExitKind;
    use crate::dax::{DaxHost, DaxMemory, DaxOptions, MemorySpan, apply_dax_mem_limit};
    use crate::vsock::{VSOCK_HEADER_SIZE, VsockAction, VsockHost};
    use crate::w2c::{
        FramedPacketReader, disable_sigpipe, encode_framed_packet, send_nosigpipe, set_nonblocking,
    };
    use anyhow::{Context, anyhow, bail, ensure};
    use std::collections::VecDeque;
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr::{self, NonNull};
    use std::slice;
    use std::sync::atomic::AtomicU32;
    use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    const KW_W2C_MAX_DISKS: usize = 16;
    const KW_W2C_MAX_DAX_DEVS: usize = 16;
    const KW_W2C_BLK_F_RO: u32 = 1 << 0;
    const KW_W2C_BLK_F_FLUSH: u32 = 1 << 1;
    const KW_W2C_BLK_F_DISCARD: u32 = 1 << 2;
    const KW_W2C_BLK_F_WRITE_ZEROES: u32 = 1 << 3;

    const KW_W2C_ERR_INVALID: c_int = -1;
    const KW_W2C_ERR_TRAP: c_int = -2;
    const KW_W2C_ERR_STOPPED: c_int = -3;

    const KW_EIO: c_int = 5;
    const KW_EAGAIN: c_int = 11;
    const KW_EINVAL: c_int = 22;
    const KW_EROFS: c_int = 30;
    const KW_EOPNOTSUPP: c_int = 95;
    const ZERO_CHUNK_BYTES: usize = 65_536;
    const MAX_GUEST_TX_PAYLOAD: usize = 64 * 1024;
    const MAX_PENDING_GUEST_TX_BYTES: usize = 4 * 1024 * 1024;
    const MAX_PENDING_RAW_RX_BYTES: usize = 4 * 1024 * 1024;
    const DELIVER_RETRY_DELAY: Duration = Duration::from_millis(5);

    #[repr(C)]
    struct KwW2cVm {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct KwW2cBlkInfo {
        size: u64,
        flags: u32,
        block_size: u32,
    }

    #[repr(C)]
    struct KwW2cBlkOps {
        ctx: *mut c_void,
        info: KwW2cBlkInfo,
        read: Option<unsafe extern "C" fn(*mut c_void, u64, *mut u8, usize) -> c_int>,
        write: Option<unsafe extern "C" fn(*mut c_void, u64, *const u8, usize) -> c_int>,
        flush: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
        discard: Option<unsafe extern "C" fn(*mut c_void, u64, usize) -> c_int>,
        write_zeroes: Option<unsafe extern "C" fn(*mut c_void, u64, usize) -> c_int>,
    }

    #[repr(C)]
    struct KwW2cVsockOps {
        ctx: *mut c_void,
        on_init: Option<unsafe extern "C" fn(*mut c_void, u32, u32)>,
        on_send: Option<unsafe extern "C" fn(*mut c_void, *const u8, *const u8, u32) -> c_int>,
    }

    type KwW2cDaxFaultCb = Option<unsafe extern "C" fn(*mut c_void, u64, u32, bool)>;

    #[repr(C)]
    struct KwW2cDaxInfo {
        phys_base: u64,
        window_len: u64,
        disk_size: u64,
        page_size: u32,
        flags: u32,
    }

    #[repr(C)]
    struct KwW2cDaxOps {
        ctx: *mut c_void,
        info: KwW2cDaxInfo,
        commit: Option<unsafe extern "C" fn(*mut c_void, u32) -> c_int>,
        unmap: Option<unsafe extern "C" fn(*mut c_void, u32, u64, u64) -> c_int>,
        maybe_reclaim: Option<unsafe extern "C" fn(*mut c_void, u32)>,
    }

    #[repr(C)]
    struct KwW2cDaxMemCfg {
        ram_limit: u64,
        dax_total_size: u64,
        state_table: *mut u8,
        state_table_len: usize,
        dirty_list: *mut u32,
        dirty_count: *mut u32,
        dirty_cap: u32,
        fault_cb: KwW2cDaxFaultCb,
        fault_ctx: *mut c_void,
        fast_wp_dirty_list: bool,
        read_only: bool,
    }

    #[repr(C)]
    struct KwW2cConfig {
        mem_mib: usize,
        cmdline: *const c_char,
        disks: *const KwW2cBlkOps,
        num_disks: usize,
        vsock: *const KwW2cVsockOps,
        console_write: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize)>,
        console_ctx: *mut c_void,
        dax_devs: *const KwW2cDaxOps,
        num_dax_devs: usize,
        dax_total_bytes: u64,
        cpus: u32,
    }

    unsafe extern "C" {
        fn kw_w2c_create(cfg: *const KwW2cConfig) -> *mut KwW2cVm;
        fn kw_w2c_memory_data(
            vm: *mut KwW2cVm,
            ram_bytes_out: *mut u64,
            total_bytes_out: *mut u64,
        ) -> *mut u8;
        fn kw_w2c_dax_attach(vm: *mut KwW2cVm, cfg: *const KwW2cDaxMemCfg) -> c_int;
        fn kw_w2c_dax_detach(vm: *mut KwW2cVm);
        fn kw_w2c_dax_quiesce_begin(vm: *mut KwW2cVm);
        fn kw_w2c_dax_quiesce_end(vm: *mut KwW2cVm);
        fn kw_w2c_dax_quiesce(vm: *mut KwW2cVm);
        fn kw_w2c_destroy(vm: *mut KwW2cVm);
        fn kw_w2c_run(vm: *mut KwW2cVm) -> c_int;
        fn kw_w2c_vsock_deliver(vm: *mut KwW2cVm, pkt: *const u8, len: u32) -> c_int;
        fn kw_w2c_vsock_notify(vm: *mut KwW2cVm);
        fn kw_w2c_request_stop(vm: *mut KwW2cVm);
        fn kw_w2c_last_trap(vm: *const KwW2cVm) -> c_int;
    }

    struct LiveVmPtr {
        ptr: Mutex<Option<NonNull<KwW2cVm>>>,
    }

    // SAFETY: `kw_w2c_vsock_deliver`, `kw_w2c_vsock_notify`, and `kw_w2c_request_stop` are
    // documented thread-safe in `unkernel_w2c.h`, and `LiveVmPtr`'s mutex prevents
    // `kw_w2c_destroy` from freeing the pointer while another thread is calling them.
    unsafe impl Send for LiveVmPtr {}
    unsafe impl Sync for LiveVmPtr {}

    impl LiveVmPtr {
        fn new() -> Arc<Self> {
            Arc::new(Self { ptr: Mutex::new(None) })
        }

        fn set(&self, ptr: NonNull<KwW2cVm>) {
            *self.ptr.lock().unwrap_or_else(|e| e.into_inner()) = Some(ptr);
        }

        fn take(&self) -> Option<NonNull<KwW2cVm>> {
            self.ptr.lock().unwrap_or_else(|e| e.into_inner()).take()
        }

        fn is_live(&self) -> bool {
            self.ptr.lock().unwrap_or_else(|e| e.into_inner()).is_some()
        }

        fn deliver_vsock(&self, pkt: &[u8]) -> bool {
            let Ok(len) = u32::try_from(pkt.len()) else {
                return false;
            };
            let guard = self.ptr.lock().unwrap_or_else(|e| e.into_inner());
            let Some(vm) = *guard else {
                return false;
            };
            // SAFETY: `vm` is live while `guard` is held and `pkt` is valid for `len` bytes.
            unsafe { kw_w2c_vsock_deliver(vm.as_ptr(), pkt.as_ptr(), len) == 0 }
        }

        fn notify_vsock(&self) {
            let guard = self.ptr.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(vm) = *guard {
                // SAFETY: `vm` is live while `guard` is held.
                unsafe { kw_w2c_vsock_notify(vm.as_ptr()) };
            }
        }

        fn request_stop(&self) {
            let guard = self.ptr.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(vm) = *guard {
                // SAFETY: `vm` is live while `guard` is held.
                unsafe { kw_w2c_request_stop(vm.as_ptr()) };
            }
        }
    }

    enum LibVsockEvent {
        Init { guest_cid: u32, rx_max: u32 },
        GuestPacket { hdr: [u8; VSOCK_HEADER_SIZE], payload: Vec<u8> },
        Connect { port: u32, timeout: Duration, reply: mpsc::Sender<io::Result<VsockStream>> },
        Action(VsockAction),
        Stop,
    }

    struct LibVsockQueueState {
        events: VecDeque<LibVsockEvent>,
        guest_tx_bytes: usize,
        guest_tx_throttled: bool,
        closed: bool,
    }

    /// Non-reentrant event queue feeding the dedicated `cladefs-w2c-lib-vsock` pump thread that
    /// exclusively owns `VsockHost`, runs `poll_timers`, and delivers packets via peek-then-pop.
    struct LibVsockQueue {
        state: Mutex<LibVsockQueueState>,
        cv: Condvar,
    }

    impl LibVsockQueue {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(LibVsockQueueState {
                    events: VecDeque::new(),
                    guest_tx_bytes: 0,
                    guest_tx_throttled: false,
                    closed: false,
                }),
                cv: Condvar::new(),
            })
        }

        fn push(&self, ev: LibVsockEvent) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                drop(ev);
                return;
            }
            st.events.push_back(ev);
            self.cv.notify_one();
        }

        fn push_guest_packet(&self, hdr: [u8; VSOCK_HEADER_SIZE], payload: Vec<u8>) -> c_int {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return -KW_EIO;
            }
            let cost = VSOCK_HEADER_SIZE.saturating_add(payload.len());
            if st.guest_tx_bytes.saturating_add(cost) > MAX_PENDING_GUEST_TX_BYTES {
                st.guest_tx_throttled = true;
                return -KW_EAGAIN;
            }
            st.guest_tx_bytes = st.guest_tx_bytes.saturating_add(cost);
            st.events.push_back(LibVsockEvent::GuestPacket { hdr, payload });
            self.cv.notify_one();
            0
        }

        fn close(&self) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            st.events.clear();
            st.guest_tx_bytes = 0;
            self.cv.notify_all();
        }

        fn drain_or_wait(
            &self,
            out: &mut Vec<LibVsockEvent>,
            deadline: Option<Instant>,
        ) -> (bool, bool) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.events.is_empty() && !st.closed {
                match deadline {
                    Some(dl) => {
                        let now = Instant::now();
                        if now < dl {
                            let wait =
                                dl.saturating_duration_since(now).min(Duration::from_secs(60));
                            let (next, _) =
                                self.cv.wait_timeout(st, wait).unwrap_or_else(|e| e.into_inner());
                            st = next;
                        }
                    }
                    None => {
                        let (next, _) = self
                            .cv
                            .wait_timeout(st, Duration::from_secs(1))
                            .unwrap_or_else(|e| e.into_inner());
                        st = next;
                    }
                }
            }
            let mut drained_bytes: usize = 0;
            for ev in st.events.drain(..) {
                if let LibVsockEvent::GuestPacket { ref payload, .. } = ev {
                    drained_bytes = drained_bytes
                        .saturating_add(VSOCK_HEADER_SIZE.saturating_add(payload.len()));
                }
                out.push(ev);
            }
            st.guest_tx_bytes = st.guest_tx_bytes.saturating_sub(drained_bytes);
            let resume_guest_tx =
                st.guest_tx_throttled && st.guest_tx_bytes < MAX_PENDING_GUEST_TX_BYTES / 2;
            if resume_guest_tx {
                st.guest_tx_throttled = false;
            }
            (st.closed, resume_guest_tx)
        }
    }

    fn run_w2c_lib_vsock_pump(queue: Arc<LibVsockQueue>, vm_ptr: Arc<LiveVmPtr>) {
        let notify_q = Arc::clone(&queue);
        let mut host = VsockHost::new(
            true,
            Arc::new(move |action| {
                notify_q.push(LibVsockEvent::Action(action));
            }),
        );

        let mut events: Vec<LibVsockEvent> = Vec::new();
        let mut stopped = false;
        let mut next_wait: Option<Instant> = None;

        while !stopped {
            events.clear();
            let (closed, resume_guest_tx) = queue.drain_or_wait(&mut events, next_wait);
            if resume_guest_tx {
                vm_ptr.notify_vsock();
            }
            for ev in events.drain(..) {
                match ev {
                    LibVsockEvent::Init { guest_cid, rx_max } => {
                        // Return value only indicates whether packets were queued; delivered below.
                        let _ = host.driver_init(guest_cid, rx_max);
                    }
                    LibVsockEvent::GuestPacket { hdr, payload } => {
                        // Invalid guest packets are ignored by VsockHost; replies delivered below.
                        let _ = host.handle_raw_guest_packet(&hdr, &payload);
                    }
                    LibVsockEvent::Connect { port, timeout, reply } => {
                        // Boolean return only indicates whether TX packets were queued; delivered below.
                        let _ = host.start_connect(port, timeout, reply);
                    }
                    LibVsockEvent::Action(action) => {
                        // Boolean return only indicates whether TX packets were queued; delivered below.
                        let _ = host.handle_action(action);
                    }
                    LibVsockEvent::Stop => {
                        stopped = true;
                        break;
                    }
                }
            }
            if stopped || closed {
                break;
            }

            let (_, timer_deadline) = host.poll_timers(Instant::now());

            // Deliver host -> guest packets via peek-then-pop so delivery backpressure leaves
            // undelivered packets in `VsockHost::to_guest` rather than dropping them.
            let mut deliver_retry: Option<Instant> = None;
            while let Some(pkt) = host.peek_to_guest_packet() {
                if vm_ptr.deliver_vsock(pkt) {
                    // Pop the exact packet just peeked and delivered above.
                    let _ = host.pop_to_guest_packet();
                } else {
                    if !vm_ptr.is_live() {
                        stopped = true;
                    } else {
                        deliver_retry = Instant::now().checked_add(DELIVER_RETRY_DELAY);
                    }
                    break;
                }
            }

            next_wait = match (timer_deadline, deliver_retry) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
        }

        queue.close();
        host.abort_all();
    }

    fn io_err_to_kw_errno(err: &std::io::Error) -> c_int {
        match err.raw_os_error() {
            Some(libc::EROFS) => -KW_EROFS,
            Some(libc::EOPNOTSUPP) => -KW_EOPNOTSUPP,
            _ => -KW_EIO,
        }
    }

    unsafe extern "C" fn blk_read_cb(
        ctx: *mut c_void,
        offset: u64,
        buf: *mut u8,
        len: usize,
    ) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() || (buf.is_null() && len > 0) {
                return -KW_EIO;
            }
            // SAFETY: `ctx` points to a live `Box<dyn BlockDisk>` owned by the VM thread.
            let disk: &dyn BlockDisk = unsafe { &*ctx.cast::<Box<dyn BlockDisk>>() }.as_ref();
            let dst = if len == 0 {
                &mut []
            } else {
                // SAFETY: `wasm2c-host.c` validated `buf..buf+len` within guest linear memory.
                unsafe { slice::from_raw_parts_mut(buf, len) }
            };
            match disk.read_at(offset, dst) {
                Ok(()) => 0,
                Err(e) => io_err_to_kw_errno(&e),
            }
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn blk_write_cb(
        ctx: *mut c_void,
        offset: u64,
        buf: *const u8,
        len: usize,
    ) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() || (buf.is_null() && len > 0) {
                return -KW_EIO;
            }
            // SAFETY: `ctx` points to a live `Box<dyn BlockDisk>` owned by the VM thread.
            let disk: &dyn BlockDisk = unsafe { &*ctx.cast::<Box<dyn BlockDisk>>() }.as_ref();
            if disk.read_only() {
                return -KW_EROFS;
            }
            let src = if len == 0 {
                &[]
            } else {
                // SAFETY: `wasm2c-host.c` validated `buf..buf+len` within guest linear memory.
                unsafe { slice::from_raw_parts(buf, len) }
            };
            match disk.write_at(offset, src) {
                Ok(()) => 0,
                Err(e) => io_err_to_kw_errno(&e),
            }
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn blk_flush_cb(ctx: *mut c_void) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return -KW_EIO;
            }
            // SAFETY: `ctx` points to a live `Box<dyn BlockDisk>` owned by the VM thread.
            let disk: &dyn BlockDisk = unsafe { &*ctx.cast::<Box<dyn BlockDisk>>() }.as_ref();
            match disk.flush() {
                Ok(()) => 0,
                Err(e) => io_err_to_kw_errno(&e),
            }
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn blk_discard_cb(ctx: *mut c_void, offset: u64, len: usize) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return -KW_EIO;
            }
            // SAFETY: `ctx` points to a live `Box<dyn BlockDisk>` owned by the VM thread.
            let disk: &dyn BlockDisk = unsafe { &*ctx.cast::<Box<dyn BlockDisk>>() }.as_ref();
            if disk.read_only() {
                return -KW_EROFS;
            }
            match disk.discard(offset, len as u64) {
                Ok(()) => 0,
                Err(e) => io_err_to_kw_errno(&e),
            }
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn blk_write_zeroes_cb(ctx: *mut c_void, offset: u64, len: usize) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return -KW_EIO;
            }
            // SAFETY: `ctx` points to a live `Box<dyn BlockDisk>` owned by the VM thread.
            let disk: &dyn BlockDisk = unsafe { &*ctx.cast::<Box<dyn BlockDisk>>() }.as_ref();
            if disk.read_only() {
                return -KW_EROFS;
            }
            let zeros = vec![0u8; ZERO_CHUNK_BYTES];
            let mut rem = len;
            let mut cur = offset;
            while rem > 0 {
                let n = rem.min(zeros.len());
                if let Err(e) = disk.write_at(cur, &zeros[..n]) {
                    return io_err_to_kw_errno(&e);
                }
                cur = cur.saturating_add(n as u64);
                rem -= n;
            }
            0
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn vsock_on_init_cb(ctx: *mut c_void, guest_cid: u32, rx_max: u32) {
        // Void extern "C" callback cannot unwind across FFI boundary.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return;
            }
            // SAFETY: `ctx` points to a live `LibVsockQueue` owned by the VM thread.
            let queue = unsafe { &*ctx.cast::<LibVsockQueue>() };
            queue.push(LibVsockEvent::Init { guest_cid, rx_max });
        }));
    }

    unsafe extern "C" fn vsock_on_send_cb(
        ctx: *mut c_void,
        hdr44: *const u8,
        data: *const u8,
        len: u32,
    ) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() || hdr44.is_null() || (data.is_null() && len > 0) {
                return -KW_EINVAL;
            }
            let Ok(payload_len) = usize::try_from(len) else {
                return -KW_EINVAL;
            };
            if payload_len > MAX_GUEST_TX_PAYLOAD {
                return -KW_EINVAL;
            }
            // SAFETY: `ctx` points to a live `LibVsockQueue`; `hdr44` has 44 bytes and `data`
            // has `payload_len` bytes validated by `wasm2c-host.c`.
            let queue = unsafe { &*ctx.cast::<LibVsockQueue>() };
            let mut hdr = [0u8; VSOCK_HEADER_SIZE];
            hdr.copy_from_slice(unsafe { slice::from_raw_parts(hdr44, VSOCK_HEADER_SIZE) });
            let payload = if payload_len == 0 {
                Vec::new()
            } else {
                unsafe { slice::from_raw_parts(data, payload_len) }.to_vec()
            };
            queue.push_guest_packet(hdr, payload)
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn console_write_cb(ctx: *mut c_void, data: *const u8, len: usize) {
        // Void extern "C" callback cannot unwind across FFI boundary.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() || data.is_null() || len == 0 {
                return;
            }
            // SAFETY: `ctx` points to a live `ConsoleSink` owned by the VM thread.
            let sink = unsafe { &*ctx.cast::<ConsoleSink>() };
            let bytes = unsafe { slice::from_raw_parts(data, len) };
            sink(bytes);
        }));
    }

    struct RawVsockTxState {
        pkts: VecDeque<Vec<u8>>,
        bytes: usize,
        throttled: bool,
        closed: bool,
    }

    struct RawVsockTxQueue {
        wake_wr: OwnedFd,
        state: Mutex<RawVsockTxState>,
    }

    impl RawVsockTxQueue {
        fn new(wake_wr: OwnedFd) -> Arc<Self> {
            Arc::new(Self {
                wake_wr,
                state: Mutex::new(RawVsockTxState {
                    pkts: VecDeque::new(),
                    bytes: 0,
                    throttled: false,
                    closed: false,
                }),
            })
        }

        fn push_guest_packet(&self, hdr: [u8; VSOCK_HEADER_SIZE], payload: &[u8]) -> c_int {
            let mut raw = Vec::with_capacity(VSOCK_HEADER_SIZE.saturating_add(payload.len()));
            raw.extend_from_slice(&hdr);
            raw.extend_from_slice(payload);
            let Some(framed) = encode_framed_packet(&raw) else {
                return -KW_EINVAL;
            };
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return -KW_EIO;
            }
            if st.bytes.saturating_add(framed.len()) > MAX_PENDING_GUEST_TX_BYTES {
                st.throttled = true;
                return -KW_EAGAIN;
            }
            st.bytes = st.bytes.saturating_add(framed.len());
            st.pkts.push_back(framed);
            drop(st);
            self.signal_wake();
            0
        }

        fn drain_into(&self, out: &mut VecDeque<Vec<u8>>) -> (bool, bool) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut drained: usize = 0;
            while let Some(p) = st.pkts.pop_front() {
                drained = drained.saturating_add(p.len());
                out.push_back(p);
            }
            st.bytes = st.bytes.saturating_sub(drained);
            let resume_guest_tx = st.throttled && st.bytes < MAX_PENDING_GUEST_TX_BYTES / 2;
            if resume_guest_tx {
                st.throttled = false;
            }
            (st.closed, resume_guest_tx)
        }

        fn close(&self) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            st.pkts.clear();
            st.bytes = 0;
            drop(st);
            self.signal_wake();
        }

        fn signal_wake(&self) {
            let b = [1u8; 1];
            // Best-effort non-blocking wakeup on the socketpair (EAGAIN => already woken).
            let _ = send_nosigpipe(self.wake_wr.as_raw_fd(), &b);
        }
    }

    unsafe extern "C" fn raw_vsock_on_send_cb(
        ctx: *mut c_void,
        hdr44: *const u8,
        data: *const u8,
        len: u32,
    ) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() || hdr44.is_null() || (data.is_null() && len > 0) {
                return -KW_EINVAL;
            }
            let Ok(payload_len) = usize::try_from(len) else {
                return -KW_EINVAL;
            };
            if payload_len > MAX_GUEST_TX_PAYLOAD {
                return -KW_EINVAL;
            }
            // SAFETY: `ctx` points to a live `RawVsockTxQueue`; `hdr44`/`data` are validated.
            let queue = unsafe { &*ctx.cast::<RawVsockTxQueue>() };
            let mut hdr = [0u8; VSOCK_HEADER_SIZE];
            hdr.copy_from_slice(unsafe { slice::from_raw_parts(hdr44, VSOCK_HEADER_SIZE) });
            let payload = if payload_len == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(data, payload_len) }
            };
            queue.push_guest_packet(hdr, payload)
        }));
        res.unwrap_or(-KW_EIO)
    }

    fn create_wake_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1i32; 2];
        // SAFETY: `fds` is a 2-element `c_int` array.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Both descriptors were freshly created by `socketpair`.
        let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for fd in [rd.as_raw_fd(), wr.as_raw_fd()] {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            disable_sigpipe(fd)?;
            set_nonblocking(fd)?;
        }
        Ok((rd, wr))
    }

    fn run_raw_vsock_bridge(
        raw_fd: OwnedFd,
        wake_rd: OwnedFd,
        tx_queue: Arc<RawVsockTxQueue>,
        vm_ptr: Arc<LiveVmPtr>,
    ) {
        // Parent already configures socketpair flags; best-effort safety belt if passed raw FD.
        let _ = disable_sigpipe(raw_fd.as_raw_fd());
        // Best-effort non-blocking setup; poll/read handles any subsequent I/O error explicitly.
        let _ = set_nonblocking(raw_fd.as_raw_fd());

        let mut decoder = FramedPacketReader::new();
        let mut decoded_batch: Vec<Vec<u8>> = Vec::new();
        let mut rx_pending: VecDeque<Vec<u8>> = VecDeque::new();
        let mut rx_pending_bytes: usize = 0;
        let mut tx_wire: VecDeque<Vec<u8>> = VecDeque::new();
        let mut tx_head_off: usize = 0;
        let mut read_buf = [0u8; 64 * 1024];
        let mut wake_buf = [0u8; 64];
        let mut peer_closed = false;

        loop {
            let (closed, resume_guest_tx) = tx_queue.drain_into(&mut tx_wire);
            if resume_guest_tx {
                vm_ptr.notify_vsock();
            }
            if closed {
                break;
            }

            // Deliver queued host -> guest packets via peek-then-pop with retry on ring full.
            let mut retry_deliver = false;
            while let Some(pkt) = rx_pending.front() {
                if vm_ptr.deliver_vsock(pkt) {
                    if let Some(popped) = rx_pending.pop_front() {
                        rx_pending_bytes = rx_pending_bytes.saturating_sub(popped.len());
                    }
                } else {
                    if !vm_ptr.is_live() {
                        tx_queue.close();
                        return;
                    }
                    retry_deliver = true;
                    break;
                }
            }

            // Flush guest -> host framed packets to the socketpair without raising SIGPIPE.
            while let Some(front) = tx_wire.front() {
                let slice = &front[tx_head_off..];
                let n = send_nosigpipe(raw_fd.as_raw_fd(), slice);
                if n > 0 {
                    tx_head_off = tx_head_off.saturating_add(n as usize);
                    if tx_head_off >= front.len() {
                        tx_wire.pop_front();
                        tx_head_off = 0;
                    }
                } else if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    peer_closed = true;
                    break;
                } else {
                    peer_closed = true;
                    break;
                }
            }
            if peer_closed {
                vm_ptr.request_stop();
                break;
            }

            let mut ev_raw = 0i16;
            if rx_pending_bytes < MAX_PENDING_RAW_RX_BYTES {
                ev_raw |= libc::POLLIN;
            }
            if !tx_wire.is_empty() {
                ev_raw |= libc::POLLOUT;
            }
            let mut pfds = [
                libc::pollfd { fd: raw_fd.as_raw_fd(), events: ev_raw, revents: 0 },
                libc::pollfd { fd: wake_rd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            let timeout_ms: c_int = if retry_deliver { 5 } else { 250 };
            // SAFETY: `pfds` points to 2 valid `pollfd` entries.
            let n =
                unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }

            if (pfds[1].revents & libc::POLLIN) != 0 {
                loop {
                    let r = unsafe {
                        libc::read(
                            wake_rd.as_raw_fd(),
                            wake_buf.as_mut_ptr().cast(),
                            wake_buf.len(),
                        )
                    };
                    if r <= 0 {
                        break;
                    }
                }
            }

            if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                vm_ptr.request_stop();
                break;
            }
            if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP)) != 0
                && rx_pending_bytes < MAX_PENDING_RAW_RX_BYTES
            {
                loop {
                    let r = unsafe {
                        libc::read(raw_fd.as_raw_fd(), read_buf.as_mut_ptr().cast(), read_buf.len())
                    };
                    if r > 0 {
                        decoded_batch.clear();
                        if decoder.feed(&read_buf[..r as usize], &mut decoded_batch).is_err() {
                            peer_closed = true;
                            break;
                        }
                        for pkt in decoded_batch.drain(..) {
                            rx_pending_bytes = rx_pending_bytes.saturating_add(pkt.len());
                            rx_pending.push_back(pkt);
                        }
                        if rx_pending_bytes >= MAX_PENDING_RAW_RX_BYTES {
                            break;
                        }
                    } else if r == 0 {
                        peer_closed = true;
                        break;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.kind() == io::ErrorKind::WouldBlock {
                            break;
                        }
                        peer_closed = true;
                        break;
                    }
                }
            }
            if peer_closed {
                vm_ptr.request_stop();
                break;
            }
        }
        tx_queue.close();
    }

    struct DaxVmContext {
        // Serializes `kwdax` callbacks (`commit`, `unmap`, `maybe_reclaim`) across SMP vCPUs.
        host: Mutex<DaxHost>,
        mem: OnceLock<DaxMemory>,
    }

    unsafe extern "C" fn dax_commit_cb(ctx: *mut c_void, idx: u32) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return -KW_EIO;
            }
            // SAFETY: `ctx` points to the pinned `DaxVmContext` alive until `kw_w2c_run` returns.
            let vm_ctx = unsafe { &*ctx.cast::<DaxVmContext>() };
            let Some(mem) = vm_ctx.mem.get() else {
                return -KW_EIO;
            };
            let mut host = vm_ctx.host.lock().unwrap_or_else(|e| e.into_inner());
            host.driver_commit(mem, idx)
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn dax_unmap_cb(ctx: *mut c_void, idx: u32, off: u64, len: u64) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return -KW_EIO;
            }
            // SAFETY: `ctx` points to the pinned `DaxVmContext` alive until `kw_w2c_run` returns.
            let vm_ctx = unsafe { &*ctx.cast::<DaxVmContext>() };
            let Some(mem) = vm_ctx.mem.get() else {
                return -KW_EIO;
            };
            let mut host = vm_ctx.host.lock().unwrap_or_else(|e| e.into_inner());
            host.driver_unmap(mem, idx, off, len)
        }));
        res.unwrap_or(-KW_EIO)
    }

    unsafe extern "C" fn dax_maybe_reclaim_cb(ctx: *mut c_void, _idx: u32) {
        // Void extern "C" callback cannot unwind across FFI boundary.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return;
            }
            // SAFETY: `ctx` points to the pinned `DaxVmContext` alive until `kw_w2c_run` returns.
            let vm_ctx = unsafe { &*ctx.cast::<DaxVmContext>() };
            let Some(mem) = vm_ctx.mem.get() else {
                return;
            };
            let mut host = vm_ctx.host.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = host.maybe_reclaim_all(mem) {
                log::warn!("unkernel_host: kwdax maybe_reclaim failed: {err:#}");
            }
        }));
    }

    struct ExitSignal {
        state: Mutex<Option<ExitResult>>,
        cv: Condvar,
    }

    impl ExitSignal {
        fn new() -> Arc<Self> {
            Arc::new(Self { state: Mutex::new(None), cv: Condvar::new() })
        }

        fn get(&self) -> Option<ExitResult> {
            self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        fn set(&self, res: ExitResult) {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_none() {
                *g = Some(res);
                self.cv.notify_all();
            }
        }

        fn wait(&self) -> ExitResult {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(ref res) = *g {
                    return res.clone();
                }
                g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
        }
    }

    enum VsockTransport {
        InProcess(Arc<LibVsockQueue>),
        RawFd(Arc<RawVsockTxQueue>),
    }

    /// Live in-process `libunkernel_w2c.a` / `libunkernel_dax_w2c.a` VM running on a dedicated OS
    /// thread.
    pub struct W2cLibVm {
        vm_ptr: Arc<LiveVmPtr>,
        vsock_transport: Option<VsockTransport>,
        exit_signal: Arc<ExitSignal>,
        vsock_thread: Mutex<Option<JoinHandle<()>>>,
        thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl W2cLibVm {
        pub fn boot(mut config: W2cLibConfig) -> Result<Self> {
            ensure!(
                config.disks.len() <= KW_W2C_MAX_DISKS,
                "too many disks ({} > {KW_W2C_MAX_DISKS})",
                config.disks.len()
            );
            ensure!(
                config.dax.len() <= KW_W2C_MAX_DAX_DEVS,
                "too many DAX devices ({} > {KW_W2C_MAX_DAX_DEVS})",
                config.dax.len()
            );

            let vm_ptr = LiveVmPtr::new();
            let exit_signal = ExitSignal::new();

            let (vsock_transport, vsock_thread) = if let Some(raw_fd) = config.raw_vsock_fd.take() {
                let (wake_rd, wake_wr) =
                    create_wake_socketpair().context("creating raw vsock wake socketpair")?;
                let tx_q = RawVsockTxQueue::new(wake_wr);
                let q_thread = Arc::clone(&tx_q);
                let vm_thread = Arc::clone(&vm_ptr);
                let bridge = thread::Builder::new()
                    .name("cladefs-w2c-raw-vsock".into())
                    .spawn(move || {
                        run_raw_vsock_bridge(raw_fd, wake_rd, q_thread, vm_thread);
                    })
                    .context("spawning cladefs-w2c-raw-vsock thread")?;
                (Some(VsockTransport::RawFd(tx_q)), Some(bridge))
            } else if config.vsock {
                let queue = LibVsockQueue::new();
                let q_pump = Arc::clone(&queue);
                let vm_pump = Arc::clone(&vm_ptr);
                // Dedicated pump thread owns `VsockHost` and drives timers + peek-then-pop delivery.
                let pump = thread::Builder::new()
                    .name("cladefs-w2c-lib-vsock".into())
                    .spawn(move || {
                        run_w2c_lib_vsock_pump(q_pump, vm_pump);
                    })
                    .context("spawning cladefs-w2c-lib-vsock thread")?;
                (Some(VsockTransport::InProcess(queue)), Some(pump))
            } else {
                (None, None)
            };

            let (boot_tx, boot_rx) = mpsc::channel::<Result<()>>();
            let vm_ptr_t = Arc::clone(&vm_ptr);
            let vsock_t = match &vsock_transport {
                Some(VsockTransport::InProcess(q)) => {
                    Some(VsockTransport::InProcess(Arc::clone(q)))
                }
                Some(VsockTransport::RawFd(q)) => Some(VsockTransport::RawFd(Arc::clone(q))),
                None => None,
            };
            let exit_t = Arc::clone(&exit_signal);

            // Dedicated thread owns the `kw_w2c_vm_t` lifecycle (outside madsim simulation).
            let handle = thread::Builder::new()
                .name("cladefs-w2c-lib".into())
                .spawn(move || {
                    run_w2c_lib_thread(config, vm_ptr_t, vsock_t, exit_t, boot_tx);
                })
                .context("spawning cladefs-w2c-lib thread")?;

            match boot_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    vm_ptr,
                    vsock_transport,
                    exit_signal,
                    vsock_thread: Mutex::new(vsock_thread),
                    thread: Mutex::new(Some(handle)),
                }),
                Ok(Err(err)) => {
                    stop_transport(&vsock_transport);
                    if let Some(p) = vsock_thread {
                        // Joining for startup rollback while preserving the primary boot error.
                        let _ = p.join();
                    }
                    // Joining for startup rollback while preserving the primary boot error.
                    let _ = handle.join();
                    Err(err)
                }
                // Channel closed means the VM thread exited before sending its boot status.
                Err(_) => {
                    stop_transport(&vsock_transport);
                    if let Some(p) = vsock_thread {
                        // Joining for startup rollback before returning the exit error.
                        let _ = p.join();
                    }
                    // Joining for startup rollback before returning the exit error.
                    let _ = handle.join();
                    bail!("cladefs-w2c-lib thread exited before reporting boot status")
                }
            }
        }

        pub fn exit_result(&self) -> Option<ExitResult> {
            self.exit_signal.get()
        }

        /// Blocks until the VM exits and joins its background threads.
        pub fn wait(&self) -> ExitResult {
            let res = self.exit_signal.wait();
            if let Some(h) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
                // Joining VM thread on teardown; a panicked thread has already exited.
                let _ = h.join();
            }
            if let Some(h) = self.vsock_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
                // Joining vsock thread on teardown; a panicked thread has already exited.
                let _ = h.join();
            }
            res
        }

        pub fn connect_vsock(&self, port: u32, timeout: Duration) -> Result<VsockStream> {
            if let Some(ex) = self.exit_result() {
                bail!("w2c_lib VM already exited ({:?}: {})", ex.kind, ex.reason);
            }
            let Some(VsockTransport::InProcess(queue)) = &self.vsock_transport else {
                bail!("in-process vsock multiplexer disabled on W2cLibVm");
            };
            let (tx, rx) = mpsc::channel();
            queue.push(LibVsockEvent::Connect { port, timeout, reply: tx });
            match rx.recv_timeout(timeout.saturating_add(Duration::from_secs(1))) {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(err)) => Err(err.into()),
                Err(_) => bail!("timed out connecting to w2c_lib guest vsock:{port}"),
            }
        }

        pub fn stop(&self) -> Result<Option<ExitResult>> {
            stop_transport(&self.vsock_transport);
            if self.exit_signal.get().is_none() {
                self.vm_ptr.request_stop();
            }
            if let Some(h) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
                // Joining VM thread on teardown; a panicked thread has already exited.
                let _ = h.join();
            }
            if let Some(h) = self.vsock_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
                // Joining vsock thread on teardown; a panicked thread has already exited.
                let _ = h.join();
            }
            Ok(self.exit_signal.get())
        }
    }

    fn stop_transport(transport: &Option<VsockTransport>) {
        match transport {
            Some(VsockTransport::InProcess(q)) => q.push(LibVsockEvent::Stop),
            Some(VsockTransport::RawFd(q)) => q.close(),
            None => {}
        }
    }

    impl Drop for W2cLibVm {
        fn drop(&mut self) {
            // Drop cannot return teardown errors; ensure VM and threads always stop.
            let _ = self.stop();
        }
    }

    fn run_w2c_lib_thread(
        config: W2cLibConfig,
        vm_ptr: Arc<LiveVmPtr>,
        vsock_transport: Option<VsockTransport>,
        exit_signal: Arc<ExitSignal>,
        boot_tx: mpsc::Sender<Result<()>>,
    ) {
        let mem_mib = config.memory_mib.max(64);
        let ram_bytes = mem_mib.saturating_mul(1024 * 1024);

        let dax_host = match DaxHost::new(config.dax) {
            Ok(h) => h,
            Err(e) => {
                // Caller may have dropped `boot_rx` after timing out.
                let _ = boot_tx.send(Err(e));
                return;
            }
        };
        let dax_enabled = dax_host.enabled();
        let dax_total_bytes = if dax_enabled {
            match dax_host.required_bytes(ram_bytes) {
                Ok(n) => n,
                Err(e) => {
                    // Caller may have dropped `boot_rx` after timing out.
                    let _ = boot_tx.send(Err(e));
                    return;
                }
            }
        } else {
            0
        };

        let effective_cmdline = if dax_enabled {
            let base =
                config.cmdline.as_deref().unwrap_or("console=hvc0 earlycon=hvc0 loglevel=3 quiet");
            match apply_dax_mem_limit(base, ram_bytes) {
                Ok(s) => Some(s),
                Err(e) => {
                    // Caller may have dropped `boot_rx` after timing out.
                    let _ = boot_tx.send(Err(e));
                    return;
                }
            }
        } else {
            config.cmdline
        };

        let cmdline_c = match effective_cmdline {
            Some(ref s) => match CString::new(s.as_str()) {
                Ok(c) => Some(c),
                Err(e) => {
                    // Caller may have dropped `boot_rx` after timing out.
                    let _ = boot_tx.send(Err(anyhow!("cmdline contains NUL byte: {e}")));
                    return;
                }
            },
            None => None,
        };

        // Pin disk boxes on the heap so their addresses remain stable across `kw_w2c_run`.
        let mut disk_boxes: Vec<Box<Box<dyn BlockDisk>>> =
            config.disks.into_iter().map(Box::new).collect();
        let mut blk_ops: Vec<KwW2cBlkOps> = Vec::with_capacity(disk_boxes.len());
        for d in &mut disk_boxes {
            let ro = d.read_only();
            let mut flags = KW_W2C_BLK_F_FLUSH | KW_W2C_BLK_F_DISCARD | KW_W2C_BLK_F_WRITE_ZEROES;
            if ro {
                flags |= KW_W2C_BLK_F_RO;
            }
            blk_ops.push(KwW2cBlkOps {
                ctx: ptr::from_mut::<Box<dyn BlockDisk>>(d.as_mut()).cast::<c_void>(),
                info: KwW2cBlkInfo { size: d.size(), flags, block_size: d.block_size() },
                read: Some(blk_read_cb),
                write: Some(blk_write_cb),
                flush: Some(blk_flush_cb),
                discard: Some(blk_discard_cb),
                write_zeroes: Some(blk_write_zeroes_cb),
            });
        }

        let dax_infos = dax_host.entry_infos();
        let dax_ctx = Box::new(DaxVmContext { host: Mutex::new(dax_host), mem: OnceLock::new() });
        let dax_ctx_ptr =
            ptr::from_ref::<DaxVmContext>(dax_ctx.as_ref()).cast_mut().cast::<c_void>();
        let mut dax_ops: Vec<KwW2cDaxOps> = Vec::with_capacity(dax_infos.len());
        for (phys_base, window_len, disk_size, page_size, flags) in dax_infos {
            dax_ops.push(KwW2cDaxOps {
                ctx: dax_ctx_ptr,
                info: KwW2cDaxInfo { phys_base, window_len, disk_size, page_size, flags },
                commit: Some(dax_commit_cb),
                unmap: Some(dax_unmap_cb),
                maybe_reclaim: Some(dax_maybe_reclaim_cb),
            });
        }

        let vsock_ops = match &vsock_transport {
            Some(VsockTransport::InProcess(q)) => Some(KwW2cVsockOps {
                ctx: Arc::as_ptr(q).cast_mut().cast::<c_void>(),
                on_init: Some(vsock_on_init_cb),
                on_send: Some(vsock_on_send_cb),
            }),
            Some(VsockTransport::RawFd(q)) => Some(KwW2cVsockOps {
                ctx: Arc::as_ptr(q).cast_mut().cast::<c_void>(),
                on_init: None,
                on_send: Some(raw_vsock_on_send_cb),
            }),
            None => None,
        };

        let console_box = config.console_sink.map(Box::new);

        let cfg = KwW2cConfig {
            mem_mib: mem_mib as usize,
            cmdline: cmdline_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            disks: if blk_ops.is_empty() { ptr::null() } else { blk_ops.as_ptr() },
            num_disks: blk_ops.len(),
            vsock: vsock_ops.as_ref().map_or(ptr::null(), ptr::from_ref),
            console_write: console_box.as_ref().map(|_| console_write_cb as _),
            console_ctx: console_box.as_ref().map_or(ptr::null_mut(), |b| {
                ptr::from_ref::<ConsoleSink>(b.as_ref()).cast_mut().cast()
            }),
            dax_devs: if dax_ops.is_empty() { ptr::null() } else { dax_ops.as_ptr() },
            num_dax_devs: dax_ops.len(),
            dax_total_bytes,
            cpus: config.cpus,
        };

        // SAFETY: All pointers in `cfg` remain valid for the duration of `kw_w2c_run` and until
        // `kw_w2c_destroy` finishes below.
        let raw_vm = unsafe { kw_w2c_create(&cfg) };
        let Some(nn_vm) = NonNull::new(raw_vm) else {
            // Caller may have dropped `boot_rx` after timing out.
            let _ = boot_tx.send(Err(anyhow!("kw_w2c_create returned NULL")));
            return;
        };

        if dax_enabled {
            let mut ram_out: u64 = 0;
            let mut total_out: u64 = 0;
            // SAFETY: `nn_vm` was just created and is exclusively owned here.
            let mem_data =
                unsafe { kw_w2c_memory_data(nn_vm.as_ptr(), &mut ram_out, &mut total_out) };
            if mem_data.is_null() {
                unsafe { kw_w2c_destroy(nn_vm.as_ptr()) };
                // Caller may have dropped `boot_rx` after timing out.
                let _ = boot_tx.send(Err(anyhow!("kw_w2c_memory_data returned NULL")));
                return;
            }
            let span = MemorySpan {
                data: mem_data,
                byte_length: ram_out as usize,
                byte_capacity: total_out as usize,
                is_memory64: true,
                is_shared: config.cpus > 1,
            };
            let vm_addr = nn_vm.as_ptr() as usize;
            let attach_hook = Arc::new(move |opts: &DaxOptions| -> Result<()> {
                let c_cfg = KwW2cDaxMemCfg {
                    ram_limit: opts.ram_limit,
                    dax_total_size: opts.dax_total_size,
                    state_table: opts.state_table,
                    state_table_len: opts.state_table_len,
                    dirty_list: opts.dirty_list,
                    dirty_count: opts.dirty_count.cast::<AtomicU32>().cast_mut().cast::<u32>(),
                    dirty_cap: opts.dirty_cap,
                    fault_cb: opts.fault_cb,
                    fault_ctx: opts.fault_ctx,
                    fast_wp_dirty_list: opts.fast_wp_dirty_list,
                    read_only: opts.read_only,
                };
                // SAFETY: `vm_addr` is `nn_vm` which stays alive until `kw_w2c_destroy` below.
                let rc = unsafe { kw_w2c_dax_attach(vm_addr as *mut KwW2cVm, &c_cfg) };
                ensure!(
                    rc == 0,
                    "kw_w2c_dax_attach failed (binary built without -DWASM_RT_DAX=1 or invalid layout)"
                );
                Ok(())
            });
            let detach_hook = Arc::new(move || {
                // SAFETY: `vm_addr` is `nn_vm` which stays alive until `kw_w2c_destroy` below.
                unsafe { kw_w2c_dax_detach(vm_addr as *mut KwW2cVm) };
            });
            let quiesce_begin_hook = Arc::new(move || {
                // SAFETY: `vm_addr` is `nn_vm` which stays alive until `kw_w2c_destroy` below.
                unsafe { kw_w2c_dax_quiesce_begin(vm_addr as *mut KwW2cVm) };
            });
            let quiesce_end_hook = Arc::new(move || {
                // SAFETY: `vm_addr` is `nn_vm` which stays alive until `kw_w2c_destroy` below.
                unsafe { kw_w2c_dax_quiesce_end(vm_addr as *mut KwW2cVm) };
            });
            let quiesce_hook = Arc::new(move || {
                // SAFETY: `vm_addr` is `nn_vm` which stays alive until `kw_w2c_destroy` below.
                unsafe { kw_w2c_dax_quiesce(vm_addr as *mut KwW2cVm) };
            });
            let dax_mem = DaxMemory::new(span, Some(attach_hook), Some(detach_hook))
                .with_quiesce_hooks(quiesce_begin_hook, quiesce_end_hook, quiesce_hook);
            // `dax_ctx.mem` is freshly created in this function and only initialized once.
            let _ = dax_ctx.mem.set(dax_mem);
            let mem_ref = dax_ctx.mem.get().expect("just set");
            let attach_res =
                dax_ctx.host.lock().unwrap_or_else(|e| e.into_inner()).attach_all(mem_ref, ram_out);
            if let Err(err) = attach_res {
                // Best-effort rollback of partially attached DAX devices before returning `err`.
                let _ = dax_ctx
                    .host
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .close_all(mem_ref, false);
                mem_ref.detach_dax();
                unsafe { kw_w2c_destroy(nn_vm.as_ptr()) };
                // Caller may have dropped `boot_rx` after timing out.
                let _ = boot_tx.send(Err(err));
                return;
            }
        }

        vm_ptr.set(nn_vm);
        // Caller may have dropped `boot_rx` after timing out.
        let _ = boot_tx.send(Ok(()));

        // SAFETY: Runs the wasm2c kernel on this dedicated thread until exit, trap, or stop.
        let rc = unsafe { kw_w2c_run(nn_vm.as_ptr()) };
        let trap = if rc == KW_W2C_ERR_TRAP {
            // SAFETY: `nn_vm` is still alive until `kw_w2c_destroy`.
            unsafe { kw_w2c_last_trap(nn_vm.as_ptr()) }
        } else {
            0
        };

        // Detach DAX devices while the linear-memory reservation is still mapped.
        if let Some(mem_ref) = dax_ctx.mem.get() {
            let commit_dirty = rc == 0 || rc == KW_W2C_ERR_STOPPED;
            if let Err(err) = dax_ctx
                .host
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close_all(mem_ref, commit_dirty)
            {
                log::error!("unkernel_host: DAX close_all failed: {err:#}");
            }
            mem_ref.detach_dax();
        }

        // Clear the shared handle under the lock before freeing `kw_w2c_vm_t` so no concurrent
        // `kw_w2c_vsock_deliver` / `kw_w2c_request_stop` can race with `kw_w2c_destroy`.
        let to_destroy = vm_ptr.take();
        stop_transport(&vsock_transport);
        if let Some(vm) = to_destroy {
            // SAFETY: Exclusive owner after `vm_ptr.take()` returned `Some`.
            unsafe { kw_w2c_destroy(vm.as_ptr()) };
        }

        let res = match rc {
            0 => ExitResult { code: 0, kind: ExitKind::Halt, reason: "guest exited 0".into() },
            KW_W2C_ERR_STOPPED => {
                ExitResult { code: 0, kind: ExitKind::Stopped, reason: "stopped by host".into() }
            }
            KW_W2C_ERR_TRAP => ExitResult {
                code: 254,
                kind: ExitKind::Trap,
                reason: format!("wasm2c trap code {trap}"),
            },
            KW_W2C_ERR_INVALID => ExitResult {
                code: 255,
                kind: ExitKind::Fatal,
                reason: "kw_w2c_run returned KW_W2C_ERR_INVALID".into(),
            },
            other => ExitResult {
                code: u32::try_from(other).unwrap_or(255),
                kind: ExitKind::Panic,
                reason: format!("wasm2c guest exited with code {other}"),
            },
        };
        exit_signal.set(res);
    }
}

#[cfg(not(feature = "w2c_lib"))]
mod imp {
    use super::*;
    use crate::ExitKind;
    use anyhow::bail;

    /// Stub handle when `feature = "w2c_lib"` (`libunkernel_w2c.a`) is not linked in this build.
    pub struct W2cLibVm;

    impl W2cLibVm {
        pub fn boot(_config: W2cLibConfig) -> Result<Self> {
            bail!(
                "in-process libunkernel_w2c.a is not linked in this build (use W2cProcessVm with unkernel-fs-hardened or cladefs-unkernel-dax)"
            )
        }

        pub fn exit_result(&self) -> Option<ExitResult> {
            None
        }

        pub fn wait(&self) -> ExitResult {
            ExitResult {
                code: 255,
                kind: ExitKind::Fatal,
                reason: "w2c_lib is not linked in this build".into(),
            }
        }

        pub fn connect_vsock(&self, _port: u32, _timeout: Duration) -> Result<VsockStream> {
            bail!("w2c_lib is not linked in this build")
        }

        pub fn stop(&self) -> Result<Option<ExitResult>> {
            Ok(None)
        }
    }
}

pub use imp::W2cLibVm;
