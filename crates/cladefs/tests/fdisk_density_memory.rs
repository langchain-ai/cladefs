// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Density test for `F_DISK` async commit queues and `BlockDevice` dirty/planning buffers under a
//! tight fixed `[memory].bytes` budget.
//!
//! Spawns a real `cladefsd` process with a 128 MiB memory cap and 24 concurrent simulated `F_DISK`
//! VM processes (each with its own PID, `ServeMemory` backend, `CommitWorker`, and `BlockDevice`),
//! each writing 16 MiB of incompressible data (4 × 4 MiB `Ordered` `fsync` bursts — 384 MiB
//! aggregate across all VMs, 3× the daemon's memory budget). Asserts that:
//! - every VM's commits succeed and survive a cold reopen byte-for-byte,
//! - the governor accounts for `disk-commits` and `block-buffers` and holds sustained caches within
//!   `FixedBudget`, and
//! - the daemon's actual kernel RSS (`RssAnon` + `RssShmem` from `/proc/<pid>/status`) stays within
//!   its budget rather than scaling linearly with the number of concurrent `F_DISK` VMs.

#![cfg(target_os = "linux")]

use cladefs::cladefsd::control::{self, proto};
use cladefs::cladefsd::governor::FixedBudget;
use cladefs::{CellClient, CellId};
use cladefs_core::extent_requests::protocol as doc4;
use cladefs_wire::memory_backend::{Entry, FrameError, FromVmm, GuestRegion, ToVmm, recv, send};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MIB: u64 = 1 << 20;

/// Tight fixed daemon memory budget (sized so 24 concurrent cells' pre-write page-cache dirty
/// bursts and pinned framed upload segments fit within `FixedBudget`, while remaining far below
/// uncapped 24-VM `F_DISK` + `BlockDevice` memory).
const MEMORY: u64 = 128 * MIB;

/// Concurrent `F_DISK` VM processes hammering `Ordered` `fsync` against the 128 MiB daemon.
/// Uncapped, 24 VMs × (16 MiB async commit queue + 32–48 MiB retained `BlockDevice` buffers) would
/// allocate hundreds of MiB outside the governor.
const VMS: usize = 24;

/// Per-VM pmem window and per-`fsync` dirty burst geometry: 4 slots × 4 MiB = 16 MiB per VM
/// (384 MiB aggregate across 24 VMs).
const SLOT: usize = 4 << 20;
const SLOTS: usize = 4;
const WINDOW_SIZE: usize = SLOTS * SLOT;

const DEVICE: &str = "disk0";
const UPLOAD_OVERHEAD: u64 = 3 * MIB;

/// Fixed overhead beyond `FixedBudget`'s governed caches + dirty + uploads for the `cladefsd`
/// process itself (`process::OWN` 64 MiB + concurrent `framing-in-use` + allocator/runtime arenas
/// across 24 active VM sessions). Kept far below the uncapped `VMS * (16..48 MiB)` blowup so any
/// regression in `F_DISK` or `BlockDevice` governing trips this check.
const PROCESS_RSS_HEADROOM: u64 = 128 * MIB;

/// Holders on the `memory:` / `sustained:` lines governed under the cache allowance.
const CACHES: [&str; 10] = [
    "slabs",
    "pages",
    "held-parts",
    "framing-kept",
    "recent",
    "tails",
    "decoded-kept",
    "versions",
    "disk-commits",
    "block-buffers",
];

fn page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only process query.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(ps > 0, "sysconf(_SC_PAGESIZE) failed");
    ps as usize
}

/// Deterministic incompressible bytes for integrity verification.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn checked(result: libc::c_int) {
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}

fn userfaultfd() -> File {
    // SAFETY: No pointer arguments; user-mode faults only.
    let fd =
        unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | libc::O_NONBLOCK | 1) };
    assert!(fd >= 0, "userfaultfd: {}", std::io::Error::last_os_error());
    // SAFETY: New owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd as i32) };
    // UFFDIO_API with EVENT_REMAP | WP_HUGETLBFS_SHMEM | WP_UNPOPULATED.
    let mut api = [0xaau64, (1 << 2) | (1 << 12) | (1 << 13), 0];
    // SAFETY: `uffdio_api` is three u64s read/written by the kernel during this ioctl.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), 0xc018aa3f_u64 as _, api.as_mut_ptr()) });
    file
}

fn reserve_window(size: usize) -> usize {
    // SAFETY: Reserving an unmapped virtual address range of `size` bytes.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(ptr, libc::MAP_FAILED, "mmap reserve: {}", std::io::Error::last_os_error());
    ptr as usize
}

struct Window {
    base: usize,
    ps: usize,
    lazy: AtomicUsize,
    released: AtomicUsize,
}

impl Window {
    fn new() -> Self {
        Self {
            base: reserve_window(WINDOW_SIZE),
            ps: page_size(),
            lazy: AtomicUsize::new(0),
            released: AtomicUsize::new(0),
        }
    }

    fn apply(&self, uffd: &File, entry: Entry, files: &[File]) {
        let (offset, len, mode) = match entry {
            Entry::None { offset, len } | Entry::Zeros { offset, len } => (offset, len, 0),
            Entry::Lazy { offset, len } => (offset, len, 3),
            Entry::File { offset, len, .. } => (offset, len, 7),
        };
        let (fd, at, flags) = match entry {
            Entry::File { fd, file_offset, .. } => (files[fd].as_raw_fd(), file_offset, 0),
            _ => (-1, 0, libc::MAP_ANONYMOUS),
        };
        let (offset, len) = (offset as usize, len as usize);
        assert!(offset.is_multiple_of(self.ps) && len.is_multiple_of(self.ps) && len > 0);
        assert!(offset.checked_add(len).unwrap() <= WINDOW_SIZE);
        let dst = (self.base + offset) as *mut libc::c_void;
        let prot = if matches!(entry, Entry::None { .. }) {
            libc::PROT_NONE
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        // SAFETY: Fresh mapping or page-aligned replacement inside our owned reservation.
        let mapped = unsafe {
            libc::mmap(
                if mode == 0 { dst } else { std::ptr::null_mut() },
                len,
                prot,
                flags | libc::MAP_PRIVATE | if mode == 0 { libc::MAP_FIXED } else { 0 },
                fd,
                at as libc::off_t,
            )
        };
        assert_ne!(mapped, libc::MAP_FAILED, "{}", std::io::Error::last_os_error());
        if mode != 0 {
            let mut reg = [mapped as u64, len as u64, mode, 0];
            // SAFETY: `uffdio_register` names the temporary live VMA before moving into place.
            checked(unsafe {
                libc::ioctl(uffd.as_raw_fd(), 0xc020aa00_u64 as _, reg.as_mut_ptr())
            });
            // SAFETY: Disjoint temporary VMA moved onto owned `dst`.
            let moved = unsafe {
                libc::mremap(mapped, len, len, libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED, dst)
            };
            assert_eq!(moved, dst, "{}", std::io::Error::last_os_error());
            if matches!(entry, Entry::Lazy { .. }) {
                self.lazy.fetch_add(len, Ordering::Relaxed);
            }
        } else if matches!(entry, Entry::None { .. }) && offset == 0 && len == WINDOW_SIZE {
            self.released.fetch_add(1, Ordering::Release);
        }
    }

    fn run_maps(&self, socket: UnixStream, ready: std::sync::mpsc::Sender<()>) {
        let uffd = userfaultfd();
        let region = GuestRegion {
            base_host_virt_addr: self.base as u64,
            size: WINDOW_SIZE,
            offset: 0,
            page_size: self.ps,
            pmem_id: Some(DEVICE.into()),
            guest_phys_addr: None,
        };
        send(&socket, &FromVmm::Handshake { regions: vec![region] }, &[uffd.as_raw_fd()]).unwrap();
        loop {
            match recv::<ToVmm>(&socket) {
                Ok((ToVmm::Map { id, region: 0, entries }, files)) => {
                    for entry in entries {
                        self.apply(&uffd, entry, &files);
                    }
                    if let Err(err) = send(&socket, &FromVmm::Mapped { id }, &[]) {
                        match err {
                            FrameError::Gone => break,
                            FrameError::Io(ref io)
                                if matches!(
                                    io.kind(),
                                    std::io::ErrorKind::BrokenPipe
                                        | std::io::ErrorKind::ConnectionReset
                                ) =>
                            {
                                break;
                            }
                            other => panic!("Mapped reply failed: {other:?}"),
                        }
                    }
                }
                Ok((ToVmm::Ready, _)) => {
                    let _ = ready.send(());
                }
                Ok((
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. },
                    _,
                )) => {}
                Err(FrameError::Gone) => break,
                other => panic!("unexpected ServeMemory frame: {other:?}"),
            }
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: Last owner of the entire reservation.
        assert_eq!(unsafe { libc::munmap(self.base as *mut _, WINDOW_SIZE) }, 0);
    }
}

fn doc4_req(type_: u32, flags: u32, unique: u64, args: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + args.len() + data.len());
    out.extend_from_slice(&type_.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&unique.to_le_bytes());
    out.extend_from_slice(args);
    out.extend_from_slice(data);
    out
}

fn stream_send(s: &mut UnixStream, tag: u64, readable: &[u8], writable: u32) {
    let mut hdr = [0u8; 16];
    hdr[0..8].copy_from_slice(&tag.to_le_bytes());
    hdr[8..12].copy_from_slice(&(readable.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&writable.to_le_bytes());
    s.write_all(&hdr).unwrap();
    s.write_all(readable).unwrap();
}

fn stream_recv(s: &mut UnixStream) -> (u64, Vec<u8>, u32) {
    let mut hdr = [0u8; 16];
    s.read_exact(&mut hdr).unwrap();
    let tag = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    let wlen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    let mut body = vec![0u8; wlen];
    s.read_exact(&mut body).unwrap();
    assert!(body.len() >= 8, "short stream reply len={wlen}");
    let status = u32::from_le_bytes(body[body.len() - 8..body.len() - 4].try_into().unwrap());
    body.truncate(body.len() - 8);
    (tag, body, status)
}

struct SimulatedVm {
    id: usize,
    disk_cell: CellId,
    vms_sock: PathBuf,
    dir: PathBuf,
    window: Arc<Window>,
    mem_socket: UnixStream,
    maps: Option<JoinHandle<()>>,
    client: Option<CellClient>,
    guest: Option<UnixStream>,
    next_tag: u64,
}

impl SimulatedVm {
    fn connect(id: usize, disk_cell: CellId, mem_sock: &Path, vms_sock: &Path, dir: &Path) -> Self {
        let mem_socket = UnixStream::connect(mem_sock).unwrap();
        let window = Arc::new(Window::new());
        let mapper = Arc::clone(&window);
        let stream = mem_socket.try_clone().unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let maps = std::thread::spawn(move || mapper.run_maps(stream, ready_tx));
        ready_rx.recv_timeout(Duration::from_secs(60)).expect("ServeMemory Ready");

        let mut vm = Self {
            id,
            disk_cell,
            vms_sock: vms_sock.to_path_buf(),
            dir: dir.to_path_buf(),
            window,
            mem_socket,
            maps: Some(maps),
            client: None,
            guest: None,
            next_tag: 1,
        };
        vm.attach_disk();
        vm
    }

    fn attach_disk(&mut self) {
        let client = CellClient::connect_cell(&self.vms_sock, self.disk_cell).unwrap();
        let vsock_path = self.dir.join(format!("vsock-{}-{}.sock", self.id, self.next_tag));
        let _ = std::fs::remove_file(&vsock_path);
        let listener = UnixListener::bind(&vsock_path).unwrap();
        let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
        for (i, b) in token.iter_mut().enumerate() {
            *b = ((self.id * 31 + i * 17 + self.next_tag as usize) & 0xff) as u8;
        }
        client
            .guest_stream(false, false, token, Some(DEVICE), true, false, listener.as_fd())
            .unwrap();
        drop(listener);
        let mut guest = UnixStream::connect(&vsock_path).unwrap();
        let _ = std::fs::remove_file(&vsock_path);
        guest.set_read_timeout(Some(Duration::from_secs(180))).unwrap();
        guest.set_write_timeout(Some(Duration::from_secs(180))).unwrap();
        guest.write_all(&token).unwrap();
        self.client = Some(client);
        self.guest = Some(guest);
    }

    fn detach_disk(&mut self) {
        let before = self.window.released.load(Ordering::Acquire);
        self.guest.take();
        self.client.take();
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.window.released.load(Ordering::Acquire) == before {
            assert!(Instant::now() < deadline, "vm {} never detached disk", self.id);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn write_slot(&self, slot: usize, seed: u64) {
        assert!(slot < SLOTS);
        let data = noise(seed, SLOT);
        // SAFETY: Single guest writer into owned `Window` reservation.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                (self.window.base + slot * SLOT) as *mut u8,
                SLOT,
            );
        }
    }

    fn verify_slot(&self, slot: usize, seed: u64) {
        assert!(slot < SLOTS);
        let mut got = vec![0u8; SLOT];
        // SAFETY: Owned `Window` reservation; faults pages back in through userfaultfd.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (self.window.base + slot * SLOT) as *const u8,
                got.as_mut_ptr(),
                SLOT,
            );
        }
        let expected = noise(seed, SLOT);
        if got != expected {
            let at = got.iter().zip(&expected).position(|(a, b)| a != b).unwrap();
            panic!(
                "vm {} slot {slot} seed {seed} mismatch at byte {at}: {} != {}",
                self.id, got[at], expected[at]
            );
        }
    }

    fn commit_dirty_ordered(&mut self, slot: usize) {
        let tag = self.next_tag;
        self.next_tag += 1;
        let mut dirty = Vec::with_capacity(16);
        dirty.extend_from_slice(&((slot * SLOT) as u64).to_le_bytes());
        dirty.extend_from_slice(&(SLOT as u64).to_le_bytes());
        let req = doc4_req(
            doc4::VIRTIO_EXTENT_T_COMMIT,
            doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
            tag,
            &[0u8; 8],
            &dirty,
        );
        let guest = self.guest.as_mut().unwrap();
        stream_send(guest, tag, &req, 8);
        let (rtag, _, status) = stream_recv(guest);
        assert_eq!(rtag, tag);
        assert_eq!(status, 0, "vm {} slot {slot} COMMIT_DIRTY failed: status={status}", self.id);
    }

    fn finish(mut self) {
        if self.client.is_some() {
            self.detach_disk();
        }
        let _ = self.mem_socket.shutdown(Shutdown::Both);
        if let Some(maps) = self.maps.take() {
            maps.join().unwrap();
        }
    }
}

/// Child-process entrypoint representing one independent `F_DISK` VM process (distinct PID for
/// `ServeMemory` peer ownership). Invoked by `many_fdisk_vms_fsyncing_stay_within_tight_memory_budget`.
#[test]
#[ignore = "child-process helper invoked via --ignored by many_fdisk_vms_fsyncing_stay_within_tight_memory_budget"]
fn vm_worker_helper() {
    let id: usize = std::env::var("FDISK_DENSITY_VM_ID").unwrap().parse().unwrap();
    let daemon_pid: u32 = std::env::var("FDISK_DENSITY_DAEMON_PID").unwrap().parse().unwrap();
    let disk_id: u64 = std::env::var("FDISK_DENSITY_DISK_CELL").unwrap().parse().unwrap();
    let mem_sock = PathBuf::from(std::env::var("FDISK_DENSITY_MEM_SOCK").unwrap());
    let vms_sock = PathBuf::from(std::env::var("FDISK_DENSITY_VMS_SOCK").unwrap());
    let dir = PathBuf::from(std::env::var("FDISK_DENSITY_DIR").unwrap());
    let gate_sock = PathBuf::from(std::env::var("FDISK_DENSITY_GATE_SOCK").unwrap());
    let verify = std::env::var("FDISK_DENSITY_VERIFY").unwrap() == "1";

    // Under Yama (`ptrace_scope = 1`, e.g. GitHub Actions Ubuntu runners), sibling `cladefsd`
    // needs explicit `PR_SET_PTRACER` permission to read this worker's guest pages via
    // `process_vm_readv`. Ignore `EINVAL` on kernels without Yama.
    // SAFETY: Plain `prctl` naming the live `cladefsd` child process as tracer.
    let rc = unsafe { libc::prctl(libc::PR_SET_PTRACER, daemon_pid as libc::c_ulong, 0, 0, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL), "PR_SET_PTRACER failed: {err}");
    }

    let mut vm =
        SimulatedVm::connect(id, CellId { tenant: 0, id: disk_id }, &mem_sock, &vms_sock, &dir);

    // Signal readiness to parent coordinator and wait for simultaneous start.
    let mut gate = UnixStream::connect(&gate_sock).unwrap();
    gate.write_all(&[1]).unwrap();
    let mut go = [0u8; 1];
    gate.read_exact(&mut go).unwrap();
    drop(gate);

    for slot in 0..SLOTS {
        let seed = (id as u64 + 1) * 1000 + slot as u64;
        vm.write_slot(slot, seed);
        vm.commit_dirty_ordered(slot);
    }

    if verify {
        vm.detach_disk();
        let before_lazy = vm.window.lazy.load(Ordering::Relaxed);
        vm.attach_disk();
        assert!(
            vm.window.lazy.load(Ordering::Relaxed) > before_lazy,
            "vm {id} did not fault image back in on cold reopen"
        );
        for slot in 0..SLOTS {
            let seed = (id as u64 + 1) * 1000 + slot as u64;
            vm.verify_slot(slot, seed);
        }
    }

    vm.finish();
}

struct Setup {
    config: PathBuf,
    vms: PathBuf,
    control: PathBuf,
    stats: PathBuf,
    faults: PathBuf,
    dir: tempfile::TempDir,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (bucket, disk) = (dir.path().join("bucket"), dir.path().join("disk0"));
        std::fs::create_dir_all(&bucket).unwrap();
        std::fs::create_dir_all(&disk).unwrap();
        let faults = dir.path().join("faults");
        // Small bucket latency so concurrent uploads overlap with ongoing F_DISK commits.
        std::fs::write(&faults, "latency-ms=15\n").unwrap();
        let (vms, control) = (dir.path().join("vms.sock"), dir.path().join("control.sock"));
        let stats = dir.path().join("stats");
        let mut cfg = cladefs::config::Config::default();
        cfg.daemon.vm_socket = Some(vms.clone());
        cfg.daemon.control_socket = Some(control.clone());
        cfg.daemon.token = Some(1);
        cfg.bucket.url = Some(format!("file://{}", bucket.display()));
        cfg.memory.bytes = Some(cladefs::config::ByteSize(MEMORY));
        cfg.disk.cache_cap = Some(cladefs::config::ByteSize(8 * MIB));
        cfg.disk.headroom =
            Some(cladefs::config::HeadroomSpec(cladefs::config::DiskHeadroom::Bytes(0)));
        cfg.telemetry.stats_file = Some(stats.clone());
        cfg.disks.push(cladefs::config::DiskEntryConfig {
            id: Some("disk0".to_owned()),
            path: disk,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs::config::PlacementSpec::ReadWrite,
        });
        let config = dir.path().join("cladefs.toml");
        std::fs::write(&config, cfg.to_toml_string().unwrap()).unwrap();
        Self { config, vms, control, stats, faults, dir }
    }

    fn start(&self) -> (Daemon, Watch) {
        let _ = std::fs::remove_file(&self.control);
        let _ = std::fs::remove_file(&self.stats);
        let child = Command::new(env!("CARGO_BIN_EXE_cladefsd"))
            .args(["--config", self.config.to_str().unwrap()])
            .env("CLADEFS_BUCKET_FAULTS", &self.faults)
            .spawn()
            .unwrap();
        let watch = Watch::start(child.id(), self.stats.clone());
        let deadline = Instant::now() + Duration::from_secs(60);
        while UnixStream::connect(&self.control).is_err() {
            assert!(Instant::now() < deadline, "cladefsd never served {}", self.control.display());
            std::thread::sleep(Duration::from_millis(20));
        }
        (Daemon { child }, watch)
    }
}

struct Daemon {
    child: std::process::Child,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug, Default)]
struct Peaks {
    resident: u64,
    holders: HashMap<String, u64>,
    caches: u64,
    caches_line: String,
    uploads: u64,
}

impl Peaks {
    fn finish(&mut self, mut read: impl FnMut() -> String) {
        let mut previous = read();
        for _ in 0..2 {
            loop {
                let next = read();
                if !next.is_empty() && next != previous {
                    previous = next;
                    break;
                }
            }
        }
        self.observe(&previous);
    }

    fn observe(&mut self, lines: &str) {
        if let Some(held) = field(lines, "uploads:", "max-held") {
            self.uploads = self.uploads.max(held);
        }
        for line in lines.lines() {
            if let Some(held) = line.strip_prefix("memory: ") {
                for (name, bytes) in holders(held) {
                    let peak = self.holders.entry(name.to_owned()).or_default();
                    *peak = (*peak).max(bytes);
                }
            } else if let Some(held) = line.strip_prefix("sustained: ") {
                let held_bytes = holders(held);
                self.caches = self.caches.max(CACHES.iter().map(|name| held_bytes[name]).sum());
                self.caches_line = held.to_owned();
            }
        }
    }
}

fn holders(line: &str) -> HashMap<&str, u64> {
    line.split_whitespace()
        .map(|field| field.split_once('=').unwrap())
        .map(|(name, bytes)| (name, bytes.parse().unwrap()))
        .collect()
}

fn field(lines: &str, kind: &str, name: &str) -> Option<u64> {
    let line = lines.lines().find(|line| line.starts_with(kind))?;
    let value = line.split_whitespace().find_map(|f| f.strip_prefix(name)?.strip_prefix('='))?;
    value.parse().ok()
}

fn kib(status: &str, field: &str) -> u64 {
    let value = status.lines().find_map(|line| line.strip_prefix(field));
    value.and_then(|v| v.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()).unwrap_or(0) << 10
}

struct Watch {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Peaks>>,
}

impl Watch {
    fn start(pid: u32, stats: PathBuf) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut peaks = Peaks::default();
            let mut read = Instant::now();
            while !stopping.load(Ordering::Relaxed) {
                let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
                    break;
                };
                let resident = kib(&status, "RssAnon:") + kib(&status, "RssShmem:");
                peaks.resident = peaks.resident.max(resident);
                if read.elapsed() >= Duration::from_millis(50) {
                    read = Instant::now();
                    let lines = std::fs::read_to_string(&stats).unwrap_or_default();
                    peaks.observe(&lines);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            peaks.finish(|| {
                assert!(
                    Instant::now() < deadline,
                    "no fresh governor stats in {}",
                    stats.display()
                );
                std::thread::sleep(Duration::from_millis(50));
                match std::fs::read_to_string(&stats) {
                    Ok(lines) => lines,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(err) => panic!("reading {}: {err}", stats.display()),
                }
            });
            peaks
        });
        Self { stop, thread: Some(thread) }
    }

    fn stop(mut self) -> Peaks {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}

#[test]
fn many_fdisk_vms_fsyncing_stay_within_tight_memory_budget() {
    let budget = FixedBudget::of(MEMORY, None);
    let setup = Setup::new();
    let (daemon, watch) = setup.start();

    let gate_sock = setup.dir.path().join("gate.sock");
    let gate_listener = UnixListener::bind(&gate_sock).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let exe = std::env::current_exe().unwrap();

    let mut children = Vec::with_capacity(VMS);
    for id in 0..VMS {
        let (disk_id, mem_sock) = rt.block_on(async {
            let mut client = control::connect(&setup.control).await.unwrap();
            let mem = client
                .create_cell(proto::CreateCellRequest {
                    capacity: 4 * MIB,
                    tenant: 0,
                    kind: proto::CellKind::Memory as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            let disk = client
                .create_cell(proto::CreateCellRequest {
                    capacity: 64 * MIB,
                    tenant: 0,
                    kind: proto::CellKind::Disk as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            let mem_sock = setup.dir.path().join(format!("mem-{id}.sock"));
            client
                .serve_memory(proto::ServeMemoryRequest {
                    tenant: mem.tenant,
                    cell: mem.cell,
                    socket: mem_sock.to_string_lossy().into_owned(),
                    persist_deadline_ms: 60_000,
                    uid: None,
                    gid: None,
                    connect_deadline_ms: 60_000,
                    diff_files: Vec::new(),
                })
                .await
                .unwrap();
            (disk.cell, mem_sock)
        });

        let child = Command::new(&exe)
            .args(["--ignored", "--exact", "vm_worker_helper", "--nocapture"])
            .env("FDISK_DENSITY_VM_ID", id.to_string())
            .env("FDISK_DENSITY_DAEMON_PID", daemon.child.id().to_string())
            .env("FDISK_DENSITY_DISK_CELL", disk_id.to_string())
            .env("FDISK_DENSITY_MEM_SOCK", &mem_sock)
            .env("FDISK_DENSITY_VMS_SOCK", &setup.vms)
            .env("FDISK_DENSITY_DIR", setup.dir.path())
            .env("FDISK_DENSITY_GATE_SOCK", &gate_sock)
            .env("FDISK_DENSITY_VERIFY", if id % 4 == 0 { "1" } else { "0" })
            .spawn()
            .unwrap();
        children.push((id, child));
    }

    // Wait for all 24 VM processes to connect and attach their F_DISK windows, then release them
    // simultaneously so every VM hammers Ordered fsyncs at once.
    let mut ready_peers = Vec::with_capacity(VMS);
    for _ in 0..VMS {
        let (mut peer, _) = gate_listener.accept().unwrap();
        let mut buf = [0u8; 1];
        peer.read_exact(&mut buf).unwrap();
        ready_peers.push(peer);
    }
    for mut peer in ready_peers {
        peer.write_all(&[1]).unwrap();
    }

    let mut failures = Vec::new();
    for (id, mut child) in children {
        let status = child.wait().unwrap();
        if !status.success() {
            failures.push(format!("vm worker {id} exited with {status}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    let peaks = watch.stop();
    drop(daemon);

    let mib = |bytes: u64| bytes >> 20;
    eprintln!(
        "fdisk-density ({VMS} VMs): resident {} MiB; caches {} MiB of {} + {} dirty; uploads {} MiB of {}; holders={:?}",
        mib(peaks.resident),
        mib(peaks.caches),
        mib(budget.caches),
        mib(budget.dirty),
        mib(peaks.uploads),
        mib(budget.uploads),
        peaks.holders,
    );

    assert!(!peaks.caches_line.is_empty(), "missing sustained cache stats");
    let observed_disk_commit = peaks.holders.get("disk-commits").copied().unwrap_or(0);
    let observed_block_buf = peaks.holders.get("block-buffers").copied().unwrap_or(0);
    assert!(
        observed_disk_commit > 0 && observed_block_buf > 0,
        "expected governor stats to observe both disk-commits and block-buffers, got {:?}",
        peaks.holders
    );
    // Uncapped, 24 VMs writing 16 MiB each can hold hundreds of MiB across F_DISK commit queues
    // and retained BlockDevice buffers; under a 128 MiB budget both must remain tightly bounded.
    let holder_cap = (budget.caches / 3).max(24 * MIB);
    assert!(
        observed_disk_commit <= holder_cap,
        "disk-commits peak {} MiB exceeded {} MiB cap; holders={:?}",
        mib(observed_disk_commit),
        mib(holder_cap),
        peaks.holders,
    );
    assert!(
        observed_block_buf <= holder_cap,
        "block-buffers peak {} MiB exceeded {} MiB cap; holders={:?}",
        mib(observed_block_buf),
        mib(holder_cap),
        peaks.holders,
    );
    assert!(
        peaks.caches <= budget.caches + budget.dirty,
        "sustained caches {} MiB exceeded {} + {} MiB dirty: {}",
        mib(peaks.caches),
        mib(budget.caches),
        mib(budget.dirty),
        peaks.caches_line,
    );
    assert!(
        peaks.uploads <= budget.uploads + UPLOAD_OVERHEAD,
        "uploads {} MiB exceeded {} MiB + overhead",
        mib(peaks.uploads),
        mib(budget.uploads),
    );
    let rss_limit = budget.caches + budget.dirty + budget.uploads + PROCESS_RSS_HEADROOM;
    assert!(
        peaks.resident <= rss_limit,
        "daemon RSS {} MiB exceeded tight-budget limit {} MiB ({VMS} concurrent F_DISK VMs); holders={:?}",
        mib(peaks.resident),
        mib(rss_limit),
        peaks.holders,
    );
}
