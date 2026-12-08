// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The memory backend against a VM process of the test's own, which does what Firecracker's
//! `Mappings` backend does (vendor/firecracker/src/vmm/src/memory_backend.rs): guest memory
//! reserved, a userfaultfd made, each entry mapped inaccessible, registered, then opened, every
//! map answered.

#![allow(
    clippy::single_range_in_vec_init,
    reason = "a list of one page run is a list of runs, as the code under test takes"
)]

use super::protocol::{self, Entry, FromVmm, GuestRegion, ToVmm};
use crate::server::{default_tenant, serve};
use cladefs_core::Errno;
use cladefs_core::pages::page_size;
use cladefs_wire::memory_cell::MemoryCell;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::ptr::NonNull;

fn pattern(byte: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| byte ^ (i % 251) as u8).collect()
}

/// What /proc/self/maps says maps the page at `addr`: its file's device and inode, and the
/// offset in it; anonymous memory's being "00:00 0".
fn mapped_from(addr: usize) -> (String, u64) {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (start, end) = fields[0].split_once('-').unwrap();
        let (start, end) =
            (usize::from_str_radix(start, 16).unwrap(), usize::from_str_radix(end, 16).unwrap());
        if (start..end).contains(&addr) {
            let offset = u64::from_str_radix(fields[2], 16).unwrap();
            return (format!("{} {}", fields[3], fields[4]), offset + (addr - start) as u64);
        }
    }
    panic!("{addr:#x} isn't mapped");
}

/// Whether the page at `addr` maps its file's page, the page cache's, as /proc/self/pagemap says
/// (`PM_FILE`): not a private copy, nor anonymous memory.
fn maps_file_page(addr: usize) -> bool {
    use std::os::unix::fs::FileExt;
    let pagemap = File::open("/proc/self/pagemap").unwrap();
    let mut entry = [0u8; 8];
    let at = (addr as u64 / page_size()) * 8;
    pagemap.read_exact_at(&mut entry, at).unwrap();
    let entry = u64::from_le_bytes(entry);
    assert_ne!(entry & 1 << 63, 0, "{addr:#x} isn't in memory");
    entry & 1 << 61 != 0
}

/// Whether the page at `addr` is in this process's page table, as /proc/self/pagemap says: present,
/// installed, so that a touch faults on nothing.
fn installed(addr: usize) -> bool {
    use std::os::unix::fs::FileExt;
    let pagemap = File::open("/proc/self/pagemap").unwrap();
    let mut entry = [0u8; 8];
    pagemap.read_exact_at(&mut entry, (addr as u64 / page_size()) * 8).unwrap();
    u64::from_le_bytes(entry) & 1 << 63 != 0
}

/// Reads the page of arena memory the page at `addr` maps, through a mapping of its own, as any
/// VM process of the default tenant's may map it (shared, read-only): a hole there, faulted in
/// as zeros. Returns its first byte.
fn read_arena_page_of(addr: usize) -> u8 {
    let (file, offset) = mapped_from(addr);
    let inode: u64 = file.split_whitespace().nth(1).unwrap().parse().unwrap();
    let tenant = default_tenant().unwrap();
    let arenas = [tenant.arena(), cladefs_core::pages::ArenaId::DEFAULT];
    let memory = (arenas.into_iter())
        .filter_map(|arena| tenant.arena_memory(arena))
        .find(|memory| {
            // SAFETY: A stat of a descriptor the tenant holds, into a structure of the test's.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: As above.
            let done = unsafe { libc::fstat(memory.as_raw_fd(), &mut stat) };
            done == 0 && stat.st_ino == inode
        })
        .expect("the page maps an arena's memory");
    let ps = page_size() as usize;
    // SAFETY: Maps one page of the arena's memory, read-only, unmapped below.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            ps,
            libc::PROT_READ,
            libc::MAP_SHARED,
            memory.as_raw_fd(),
            offset as libc::off_t,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);
    // SAFETY: The page just mapped, read, then unmapped.
    unsafe {
        let first = page.cast::<u8>().read_volatile();
        libc::munmap(page, ps);
        first
    }
}

/// A userfaultfd made as Firecracker makes one: through `/dev/userfaultfd`, kernel faults
/// included, no events but faults. When `wp` is true, requests shmem + unpopulated write-protect
/// features as Firecracker does for VMs with windows (board 14870).
fn userfaultfd_with(wp: bool) -> File {
    const fn ioc(dir: u64, nr: u64, size: usize) -> u64 {
        (dir << 30) | ((size as u64) << 16) | (0xaa << 8) | nr
    }
    const UFFD_FEATURE_EVENT_REMAP: u64 = 1 << 2;
    const UFFD_FEATURE_WP_HUGETLBFS_SHMEM: u64 = 1 << 12;
    const UFFD_FEATURE_WP_UNPOPULATED: u64 = 1 << 13;
    #[repr(C)]
    struct Api {
        api: u64,
        features: u64,
        ioctls: u64,
    }
    let device = std::fs::OpenOptions::new().read(true).write(true).open("/dev/userfaultfd");
    let device = device.expect("/dev/userfaultfd");
    // SAFETY: The device's ioctl making a userfaultfd, which this process owns at once.
    let fd = unsafe {
        libc::ioctl(device.as_raw_fd(), ioc(0, 0, 0) as _, libc::O_CLOEXEC | libc::O_NONBLOCK)
    };
    assert!(fd >= 0, "a userfaultfd: {}", std::io::Error::last_os_error());
    // SAFETY: The descriptor the kernel just made.
    let uffd = unsafe { File::from_raw_fd(fd) };
    let features = if wp {
        UFFD_FEATURE_EVENT_REMAP | UFFD_FEATURE_WP_HUGETLBFS_SHMEM | UFFD_FEATURE_WP_UNPOPULATED
    } else {
        0
    };
    let mut api = Api { api: 0xaa, features, ioctls: 0 };
    // SAFETY: UFFDIO_API, with the structure it takes.
    let done = unsafe { libc::ioctl(fd, ioc(3, 0x3f, size_of::<Api>()) as _, &mut api) };
    assert_eq!(done, 0, "UFFDIO_API: {}", std::io::Error::last_os_error());
    uffd
}

fn userfaultfd() -> File {
    userfaultfd_with(false)
}

/// A VM process of the test's: its guest memory, one region, its DAX windows, a pmem region each,
/// and its connection to the backend.
struct FakeVmm {
    base: NonNull<u8>,
    size: u64,
    /// Each window's memory and size, region 1 on.
    windows: Vec<(NonNull<u8>, u64)>,
    /// Its userfaultfd, handed to the backend; none of a VM process filled eagerly, as
    /// libmachine-firecracker is on macOS (board 15017).
    uffd: Option<File>,
    /// Whether window regions register uffd-wp and pre-arm `Entry::Zeros` (board 14870).
    wp: bool,
    stream: UnixStream,
    /// Number of `ToVmm::Map` messages applied on window regions (`region > 0`).
    window_maps: std::sync::atomic::AtomicUsize,
    /// Last `Entry::File` arena file offset mapped into region 0 (for reservation reclamation tests).
    last_file_offset: std::sync::atomic::AtomicU64,
}

/// Reserves `size` bytes of anonymous memory, the test's.
fn reserve(size: u64) -> NonNull<u8> {
    // SAFETY: Reserves anonymous memory, which the test owns.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    NonNull::new(base.cast()).unwrap()
}

// SAFETY: Its memory is the test's, which its threads read as a guest would.
unsafe impl Send for FakeVmm {}
// SAFETY: As above.
unsafe impl Sync for FakeVmm {}

impl FakeVmm {
    /// Guest memory of `size` bytes, handed to the backend at `socket`, mapped as it lists it.
    fn start(socket: &Path, size: u64) -> Self {
        Self::start_with(socket, size, &[])
    }

    /// Guest memory of `size` bytes and `windows`, each a pmem device's region of its ID and size,
    /// handed to the backend at `socket`, mapped as it lists them.
    fn start_with(socket: &Path, size: u64, windows: &[(&str, u64)]) -> Self {
        Self::connect(socket, size, windows, Some(userfaultfd()), false)
    }

    /// Like [`FakeVmm::start_with`], enabling uffd-wp on window regions (board 14870).
    fn start_with_wp(socket: &Path, size: u64, windows: &[(&str, u64)]) -> Self {
        Self::connect(socket, size, windows, Some(userfaultfd_with(true)), true)
    }

    /// Guest memory of `size` bytes, handed to the backend at `socket` with no userfaultfd, as
    /// libmachine-firecracker hands it on macOS: mapped as it lists it, every page, before it
    /// may start.
    fn start_eager(socket: &Path, size: u64) -> Self {
        Self::connect(socket, size, &[], None, false)
    }

    /// [`FakeVmm::start_with`], its userfaultfd `uffd` if any.
    fn connect(
        socket: &Path,
        size: u64,
        windows: &[(&str, u64)],
        uffd: Option<File>,
        wp: bool,
    ) -> Self {
        let base = reserve(size);
        let windows: Vec<(NonNull<u8>, u64, &str)> =
            windows.iter().map(|&(id, len)| (reserve(len), len, id)).collect();
        let stream = UnixStream::connect(socket).unwrap();
        let mut regions = vec![GuestRegion {
            base_host_virt_addr: base.as_ptr() as u64,
            size: size as usize,
            offset: 0,
            page_size: page_size() as usize,
            pmem_id: None,
            guest_phys_addr: Some(0),
        }];
        // Laid out after guest memory, one after another.
        let mut offset = size;
        for &(at, len, id) in &windows {
            regions.push(GuestRegion {
                base_host_virt_addr: at.as_ptr() as u64,
                size: len as usize,
                offset,
                page_size: page_size() as usize,
                pmem_id: Some(id.to_owned()),
                guest_phys_addr: None,
            });
            offset += len;
        }
        let handshake = FromVmm::Handshake { regions };
        let fds: Vec<_> = uffd.iter().map(File::as_raw_fd).collect();
        protocol::send(&stream, &handshake, &fds).unwrap();
        let windows = windows.into_iter().map(|(at, len, _)| (at, len)).collect();
        let vmm = Self {
            base,
            size,
            windows,
            uffd,
            wp,
            stream,
            window_maps: std::sync::atomic::AtomicUsize::new(0),
            last_file_offset: std::sync::atomic::AtomicU64::new(u64::MAX),
        };
        // Its maps until it is ready.
        loop {
            let (message, fds) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
            match message {
                ToVmm::Map { id, region, entries } => vmm.apply(id, region, &entries, &fds),
                ToVmm::Ready => break,
                other => panic!("unexpected {other:?} before ready"),
            }
        }
        vmm
    }

    /// Region `index`'s memory and size: guest memory's, or a window's.
    fn region(&self, index: usize) -> (NonNull<u8>, u64) {
        match index {
            0 => (self.base, self.size),
            _ => self.windows[index - 1],
        }
    }

    /// Maps `entries` over region `region` as Firecracker does: inaccessible, registered, opened;
    /// and answers map `id`.
    fn apply(&self, id: u64, region: usize, entries: &[Entry], fds: &[File]) {
        if region > 0 {
            self.window_maps.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.apply_entries(region, entries, fds);
        protocol::send(&self.stream, &FromVmm::Mapped { id }, &[]).unwrap();
    }

    /// Applies `entries` over region `region` without sending `FromVmm::Mapped`.
    fn apply_entries(&self, region: usize, entries: &[Entry], fds: &[File]) {
        let (base, size) = self.region(region);
        // UFFDIO_REGISTER_MODE_MISSING, WP, and MINOR.
        const MISSING: u64 = 1;
        const WP: u64 = 2;
        const MINOR: u64 = 4;
        let tracked = if self.wp && region > 0 { WP } else { 0 };
        for entry in entries {
            let (offset, len, fd, file_offset, mode, open) = match *entry {
                Entry::File { fd, file_offset, offset, len } => {
                    if region == 0 {
                        self.last_file_offset
                            .store(file_offset, std::sync::atomic::Ordering::Release);
                    }
                    (
                        offset,
                        len,
                        fds[fd].as_raw_fd(),
                        file_offset,
                        Some(MISSING | MINOR | tracked),
                        true,
                    )
                }
                Entry::Zeros { offset, len } => (offset, len, -1, 0, None, true),
                Entry::None { offset, len } => (offset, len, -1, 0, None, false),
                Entry::Lazy { offset, len } => (offset, len, -1, 0, Some(MISSING | tracked), true),
            };
            let mode = mode.filter(|_| {
                assert!(
                    self.uffd.is_some() || !matches!(entry, Entry::Lazy { .. }),
                    "a lazy entry for a VM process with no userfaultfd"
                );
                self.uffd.is_some()
            });
            assert!(offset + len <= size);
            let addr = base.as_ptr() as u64 + offset;
            let anonymous = if fd < 0 { libc::MAP_ANONYMOUS } else { 0 };
            if tracked != 0
                && open
                && let Some(mode) = mode
            {
                // Match Firecracker's `apply_atomic_uffd`: stage, register, and swap over `addr`
                // via `mremap(MREMAP_MAYMOVE | MREMAP_FIXED)` with no `PROT_NONE` window.
                // SAFETY: Maps a private staging range unreachable by any other thread.
                let tmp = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        len as usize,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_NORESERVE | anonymous,
                        fd,
                        file_offset as libc::off_t,
                    )
                };
                assert_ne!(tmp, libc::MAP_FAILED, "staging {entry:?}");
                #[repr(C)]
                struct Register {
                    start: u64,
                    len: u64,
                    mode: u64,
                    ioctls: u64,
                }
                let mut register = Register { start: tmp as u64, len, mode, ioctls: 0 };
                let request = (3u64 << 30) | ((size_of::<Register>() as u64) << 16) | (0xaa << 8);
                // SAFETY: UFFDIO_REGISTER on the staging range just mapped.
                let done =
                    unsafe { libc::ioctl(self.uffd().as_raw_fd(), request as _, &mut register) };
                assert_eq!(done, 0, "registering {entry:?}: {}", std::io::Error::last_os_error());
                // SAFETY: Atomically replaces `[addr, addr + len)` inside the test's reservation.
                let moved = unsafe {
                    libc::mremap(
                        tmp,
                        len as usize,
                        len as usize,
                        libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                        addr as *mut libc::c_void,
                    )
                };
                assert_ne!(
                    moved,
                    libc::MAP_FAILED,
                    "mremap {entry:?}: {}",
                    std::io::Error::last_os_error()
                );
                continue;
            }
            let prot = if open && mode.is_none() {
                libc::PROT_READ | libc::PROT_WRITE
            } else {
                libc::PROT_NONE
            };
            // SAFETY: Replaces the test's own reservation.
            let mapped = unsafe {
                libc::mmap(
                    addr as *mut libc::c_void,
                    len as usize,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_FIXED | libc::MAP_NORESERVE | anonymous,
                    fd,
                    file_offset as libc::off_t,
                )
            };
            assert_ne!(mapped, libc::MAP_FAILED, "{entry:?}");
            if let Some(mode) = mode {
                #[repr(C)]
                struct Register {
                    start: u64,
                    len: u64,
                    mode: u64,
                    ioctls: u64,
                }
                let mut register = Register { start: addr, len, mode, ioctls: 0 };
                let request = (3u64 << 30) | ((size_of::<Register>() as u64) << 16) | (0xaa << 8);
                // SAFETY: UFFDIO_REGISTER of the range just mapped.
                let done =
                    unsafe { libc::ioctl(self.uffd().as_raw_fd(), request as _, &mut register) };
                assert_eq!(done, 0, "registering {entry:?}: {}", std::io::Error::last_os_error());
            }
            if open && mode.is_some() {
                let prot = libc::PROT_READ | libc::PROT_WRITE;
                // SAFETY: Opens the range just mapped.
                let opened =
                    unsafe { libc::mprotect(addr as *mut libc::c_void, len as usize, prot) };
                assert_eq!(opened, 0);
            }
        }
    }

    /// Answers the backend's maps on a thread of its own, as Firecracker's reader does, until the
    /// test ends: what it answers persists, passed on.
    fn serve_maps(self: &std::sync::Arc<Self>) -> std::sync::mpsc::Receiver<serde_json::Value> {
        let vmm = self.clone();
        let (persisted, results) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm.stream) {
                match message {
                    ToVmm::Map { id, region, entries } => vmm.apply(id, region, &entries, &fds),
                    ToVmm::Persisted { result, .. } => persisted.send(result).unwrap(),
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {}
                    ToVmm::Ready => panic!("ready twice"),
                }
            }
        });
        results
    }

    /// Asks the backend to persist its memory, as Firecracker does making a snapshot, its vCPUs
    /// paused: what it answers, which `results` (its [`FakeVmm::serve_maps`]) passes on.
    fn persist(&self, results: &std::sync::mpsc::Receiver<serde_json::Value>) -> serde_json::Value {
        if self.uffd.is_some() {
            protocol::send(&self.stream, &FromVmm::Persist { id: None, private: None }, &[])
                .unwrap();
            return results.recv().unwrap();
        }
        // Filled eagerly, it sends its private pages, as libmachine-firecracker does.
        let pagemap = File::open("/proc/self/pagemap").unwrap();
        let start = self.base.as_ptr() as u64;
        let runs: Vec<std::ops::Range<u64>> =
            (super::pagemap::private_runs(&pagemap, start, start + self.size).unwrap())
                .into_iter()
                .map(|run| run.start - start..run.end - start)
                .collect();
        let file = tempfile::tempfile().unwrap();
        let pages = protocol::write_private(&file, &runs, page_size(), |run| {
            // SAFETY: Its guest memory, which nothing changes as it persists.
            unsafe {
                std::slice::from_raw_parts(
                    self.base.as_ptr().add(run.start as usize),
                    (run.end - run.start) as usize,
                )
            }
        })
        .unwrap();
        let persist = FromVmm::Persist { id: None, private: Some(pages) };
        protocol::send(&self.stream, &persist, &[file.as_raw_fd()]).unwrap();
        results.recv().unwrap()
    }

    /// Its userfaultfd, which a test of faults gives it.
    fn uffd(&self) -> &File {
        self.uffd.as_ref().expect("a VM process with a userfaultfd")
    }

    /// Stores `bytes` at `at` in its guest memory, as the guest would.
    fn store(&self, at: u64, bytes: &[u8]) {
        for (i, byte) in bytes.iter().enumerate() {
            // SAFETY: Its guest memory, whose faults the backend serves.
            unsafe { self.base.as_ptr().add(at as usize + i).write_volatile(*byte) };
        }
    }

    /// Its guest memory's bytes from `at` to `end`, as the guest reads them.
    fn read(&self, at: u64, end: u64) -> Vec<u8> {
        // SAFETY: Its guest memory, whose faults the backend serves.
        (at..end).map(|at| unsafe { self.base.as_ptr().add(at as usize).read_volatile() }).collect()
    }

    fn addr(&self, at: u64) -> usize {
        self.base.as_ptr() as usize + at as usize
    }

    /// Where byte `at` of window `window` (0 on) is, in its memory.
    fn window_addr(&self, window: usize, at: u64) -> usize {
        self.windows[window].0.as_ptr() as usize + at as usize
    }

    /// Window `window`'s bytes from `at` to `end`, as the guest reads them.
    fn read_window(&self, window: usize, at: u64, end: u64) -> Vec<u8> {
        let base = self.windows[window].0.as_ptr();
        // SAFETY: Its window's memory, whose faults the backend serves.
        (at..end).map(|at| unsafe { base.add(at as usize).read_volatile() }).collect()
    }
}

/// How long the tests' persists may take: as long as a test runs.
const PERSIST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(600);

/// A daemon serving a memory cell's version, made of `image`, to its VMs' memory backends.
struct Versions {
    dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    version: cladefs_core::CellVersion,
    size: u64,
}

impl Versions {
    /// A daemon, and a version of a memory cell holding `image`, `holes` (pages) discarded.
    fn of(image: &[u8], holes: std::ops::Range<u64>) -> Self {
        Self::of_holes(image, [holes])
    }

    /// A daemon, and a version of a memory cell holding `image`, each of `holes` (pages)
    /// discarded.
    fn of_holes(image: &[u8], holes: impl IntoIterator<Item = std::ops::Range<u64>>) -> Self {
        let _ = crate::logging::to_stderr();
        // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
        // the environment yet.
        unsafe {
            std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
            std::env::set_var("CLADEFSD_TOKEN", "1");
        }
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cladefsd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || serve(listener));
        let (ps, size) = (page_size(), image.len() as u64);
        let memory = MemoryCell::open(&socket, &dir.path().join("memory"), size).unwrap();
        memory.write(0, image).unwrap();
        for holes in holes {
            memory.discard(holes.start * ps, (holes.end - holes.start) * ps).unwrap();
        }
        memory.commit().unwrap();
        let version = memory.make_version().unwrap();
        memory.close().unwrap();
        Self { dir, socket, version, size }
    }

    /// A VM restored from the version, from a fork of its own named `name`, its maps answered,
    /// and the thread serving its memory.
    fn restore(
        &self,
        name: &str,
    ) -> (std::sync::Arc<FakeVmm>, std::thread::JoinHandle<Result<(), String>>) {
        self.restore_from(self.version, name)
    }

    /// A VM restored from version `version` of the memory cell, as [`Versions::restore`] does.
    fn restore_from(
        &self,
        version: cladefs_core::CellVersion,
        name: &str,
    ) -> (std::sync::Arc<FakeVmm>, std::thread::JoinHandle<Result<(), String>>) {
        self.restore_with(version, name, &[])
    }

    /// A VM restored from version `version`, as [`Versions::restore`] does, with `windows`, each
    /// a pmem device's region of its ID and size.
    fn restore_with(
        &self,
        version: cladefs_core::CellVersion,
        name: &str,
        windows: &[(&str, u64)],
    ) -> (std::sync::Arc<FakeVmm>, std::thread::JoinHandle<Result<(), String>>) {
        let limits = super::Limits { persist: PERSIST_DEADLINE, ..super::Limits::default() };
        self.restore_limited(version, name, windows, limits)
    }

    /// A VM restored from version `version`, as [`Versions::restore_with`] does, its memory
    /// backend's limits `limits`.
    fn restore_limited(
        &self,
        version: cladefs_core::CellVersion,
        name: &str,
        windows: &[(&str, u64)],
        limits: super::Limits,
    ) -> (std::sync::Arc<FakeVmm>, std::thread::JoinHandle<Result<(), String>>) {
        let (backend, serving) = self.serve_fork_limited(version, name, limits, self.size);
        (std::sync::Arc::new(FakeVmm::start_with(&backend, self.size, windows)), serving)
    }

    /// A VM restored from the version, as [`Versions::restore`] does, with no userfaultfd, filled
    /// eagerly, as libmachine-firecracker is on macOS (board 15017).
    fn restore_eager(
        &self,
        name: &str,
    ) -> (std::sync::Arc<FakeVmm>, std::thread::JoinHandle<Result<(), String>>) {
        let limits = super::Limits { persist: PERSIST_DEADLINE, ..super::Limits::default() };
        let (backend, serving) = self.serve_fork_limited(self.version, name, limits, self.size);
        (std::sync::Arc::new(FakeVmm::start_eager(&backend, self.size)), serving)
    }

    /// A fork of version `version` of the memory cell, named `name`, served by a memory backend,
    /// its persists past `persist_deadline` killing its VM process: the backend's socket, and the
    /// thread serving it.
    fn serve_fork(
        &self,
        version: cladefs_core::CellVersion,
        name: &str,
        persist_deadline: std::time::Duration,
    ) -> (std::path::PathBuf, std::thread::JoinHandle<Result<(), String>>) {
        let limits = super::Limits { persist: persist_deadline, ..super::Limits::default() };
        self.serve_fork_limited(version, name, limits, self.size)
    }

    /// A fork of version `version`, whose image is of `image` bytes, served as
    /// [`Versions::serve_fork`] does, within `limits`.
    fn serve_fork_limited(
        &self,
        version: cladefs_core::CellVersion,
        name: &str,
        limits: super::Limits,
        image: u64,
    ) -> (std::path::PathBuf, std::thread::JoinHandle<Result<(), String>>) {
        let path = self.dir.path().join(name);
        MemoryCell::open_forked(&self.socket, &path, version, image).unwrap().close().unwrap();
        let backend = self.dir.path().join(format!("{name}.sock"));
        let listener = UnixListener::bind(&backend).unwrap();
        let tenant = default_tenant().unwrap();
        let arena = tenant.memory_arena().clone();
        let embed = crate::embedded::embed_at(tenant.daemon(), &path, arena);
        let cell = tenant.daemon().runtime().handle().block_on(embed).unwrap();
        let listening = super::Listening { listener, socket: backend.clone() };
        (backend, super::serve(listening, tenant, cell, limits))
    }
}

/// Whether the page at `addr` is in memory: in the page table, or its file's page in the page
/// cache.
fn resident(addr: usize) -> bool {
    let mut vec = [0u8];
    // SAFETY: Asks of one page of the test's own mappings.
    let done =
        unsafe { libc::mincore(addr as *mut libc::c_void, page_size() as usize, vec.as_mut_ptr()) };
    assert_eq!(done, 0, "mincore: {}", std::io::Error::last_os_error());
    vec[0] & 1 != 0
}

/// A memory cell's version served as two VMs' guest memory through the memory backend, each
/// from a fork of its own: each reads the image, its holes zeros, every node's range listed as
/// its first touch reaches it; the data pages each maps are the same arena pages, shared, and
/// stay so through the cache's eviction of them, paged in again where they were as the guests
/// touch them, zeros another mapping faulted in there meanwhile never served; a store of one VM's
/// is its own, the other's page unchanged.
#[test]
fn versions_serve_guest_memory_shared_between_vms() {
    let ps = page_size();
    // Three nodes of the image's tree, the last part of one.
    const PAGES: u64 = 400;
    let size = PAGES * ps;
    let mut image = Vec::with_capacity(size as usize);
    for page in 0..PAGES {
        image.extend(pattern(page as u8, ps as usize));
    }
    let versions = Versions::of(&image, 200..230);
    image[(200 * ps) as usize..(230 * ps) as usize].fill(0);
    let ((a, _a_serving), (b, _b_serving)) = (versions.restore("one"), versions.restore("two"));
    a.serve_maps();
    b.serve_maps();
    let shared = [0, 150, 340, 399];
    assert!(a.read(0, size) == image, "the first VM's memory holds the image");
    assert!(b.read(0, size) == image, "the second VM's memory holds the image");
    let is_shared = |page: u64| {
        let (at_a, at_b) = (a.addr(page * ps), b.addr(page * ps));
        maps_file_page(at_a) && maps_file_page(at_b) && mapped_from(at_a) == mapped_from(at_b)
    };
    for page in shared {
        assert!(is_shared(page), "page {page} isn't shared");
    }
    assert_eq!(mapped_from(a.addr(210 * ps)).0, "00:00 0", "a hole maps zeros");

    cladefs_core::cache::evict_least_used(None, |_| false);
    for page in shared {
        assert!(!resident(a.addr(page * ps)), "page {page} wasn't evicted");
        // Faulted in as zeros by another mapping before the part is paged in again there: what
        // the VMs are served is still the image, never that.
        assert_eq!(read_arena_page_of(a.addr(page * ps)), 0, "page {page}'s place isn't a hole");
    }
    assert!(a.read(0, size) == image, "the first VM's memory holds the image after an eviction");
    assert!(b.read(0, size) == image, "the second VM's memory holds the image after an eviction");
    for page in shared {
        assert!(is_shared(page), "page {page} isn't shared after an eviction");
    }

    // SAFETY: A store of the guest's to its memory.
    unsafe { (a.addr(5 * ps) as *mut u8).write_volatile(0xee) };
    assert_eq!(a.read(5 * ps, 5 * ps + 1), [0xee]);
    assert!(!maps_file_page(a.addr(5 * ps)), "a store wrote the shared page");
    assert_eq!(b.read(5 * ps, 6 * ps), pattern(5, ps as usize), "the other VM's page changed");
}

/// Threads faulting on a node of the image before its map is applied are woken by it, each
/// finding its page: the first's, whose fault the map is for, and a second's, on a hole of the
/// node, whose fault the handler reads after the map, and whose page nothing installs.
#[test]
fn faults_on_a_node_mapping_are_all_woken() {
    let ps = page_size();
    let mut image = pattern(3, (16 * ps) as usize);
    let versions = Versions::of(&image, 1..4);
    image[ps as usize..(4 * ps) as usize].fill(0);
    let (vmm, _serving) = versions.restore("one");
    let first = {
        let vmm = vmm.clone();
        std::thread::spawn(move || vmm.read(0, 1))
    };
    let (map, fds) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Map { id, entries, .. } = map else { panic!("{map:?} in place of a map") };

    // Synchronize directly on `Vm::answered` queueing `second`'s fault into `pending_faults`
    // before replying to the first map (board 15271, review 281 #1620, review 283 #1641).
    let (queued_tx, queued_rx) = std::sync::mpsc::channel();
    let _hook =
        super::handler::test_hooks::on_pending_fault_queued(vmm.addr(2 * ps) as u64, move || {
            let _ = queued_tx.send(());
        });
    let second = {
        let vmm = vmm.clone();
        std::thread::spawn(move || vmm.read(2 * ps, 2 * ps + 1))
    };
    queued_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("second thread's fault was not queued by Vm::answered within 5s");
    vmm.apply(id, 0, &entries, &fds);
    vmm.serve_maps();
    assert_eq!(first.join().unwrap(), [image[0]]);
    assert_eq!(second.join().unwrap(), [0], "a hole's page");
}

/// An answer to a map the handler never sent ends the VM's memory backend: answers wait to be
/// taken, so a VM process sending them unasked holds up nothing of the daemon's but its own.
#[test]
fn answers_unasked_end_the_memory_backend() {
    let versions = Versions::of(&pattern(4, (16 * page_size()) as usize), 0..0);
    let (vmm, serving) = versions.restore("one");
    protocol::send(&vmm.stream, &FromVmm::Mapped { id: 99 }, &[]).unwrap();
    assert_eq!(serving.join().unwrap(), Err("an answer to map 99, which none waited for".into()));
}

/// A VM process that makes its userfaultfd blocking ends its memory backend, rather than leave
/// its fault thread reading for ever once the VM process is gone.
#[test]
fn blocking_userfaultfds_end_the_memory_backend() {
    let versions = Versions::of(&pattern(4, (16 * page_size()) as usize), 0..0);
    let (vmm, serving) = versions.restore("one");
    // SAFETY: Clears the flags of the test's own userfaultfd, O_NONBLOCK among them.
    assert_eq!(unsafe { libc::fcntl(vmm.uffd().as_raw_fd(), libc::F_SETFL, 0) }, 0);
    let ended = serving.join().unwrap();
    assert_eq!(ended, Err("its faults: the userfaultfd polls as an error: made blocking".into()));
}

/// A map the VM process refuses ends its memory backend, saying why, and shuts its socket: the
/// VM process sees its backend gone, as Firecracker goes then (`MemoryBackendLost`), rather than
/// leave the vCPU whose fault the map was for waiting for ever.
#[test]
fn maps_refused_end_the_memory_backend() {
    let ps = page_size();
    let versions = Versions::of(&pattern(7, (16 * ps) as usize), 0..0);
    let (vmm, serving) = versions.restore("one");
    let toucher = vmm.clone();
    // Its fault waits for ever: the test's process ends it.
    std::thread::spawn(move || toucher.read(0, 1));
    let (map, _) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Map { id, .. } = map else { panic!("{map:?} in place of a map") };
    let refused = FromVmm::MapRefused { id, error: "no room".into() };
    protocol::send(&vmm.stream, &refused, &[]).unwrap();
    assert_eq!(serving.join().unwrap(), Err("no room".to_owned()));
    let after = protocol::recv::<ToVmm>(&vmm.stream);
    assert!(matches!(after, Err(protocol::FrameError::Gone)), "{after:?}");
}

/// A persist keeps what the guest stored: the version it answers holds the VM's memory, stores
/// over data and over a hole, a page zeroed a hole, and a VM restored from it reads that; the VM
/// persisted reads what it did, its pages written shared again, with the restored VM's, the page
/// it zeroed zeros.
#[test]
fn persists_keep_what_guests_stored_shared_again() {
    let ps = page_size();
    const PAGES: u64 = 400;
    let size = PAGES * ps;
    let mut image = Vec::with_capacity(size as usize);
    for page in 0..PAGES {
        image.extend(pattern(page as u8, ps as usize));
    }
    let versions = Versions::of(&image, 200..230);
    image[(200 * ps) as usize..(230 * ps) as usize].fill(0);
    let (a, _a_serving) = versions.restore("one");
    let persisted = a.serve_maps();
    assert!(a.read(0, size) == image, "the VM's memory holds the image");
    let mut expected = image.clone();
    let mut store = |page: u64, bytes: Vec<u8>| {
        a.store(page * ps, &bytes);
        expected[(page * ps) as usize..((page + 1) * ps) as usize].copy_from_slice(&bytes);
    };
    store(5, pattern(0xa5, ps as usize));
    store(210, pattern(0x77, ps as usize));
    store(7, vec![0; ps as usize]);
    store(399, pattern(0x3c, ps as usize));

    let result = a.persist(&persisted);
    let version: cladefs_core::CellVersion =
        serde_json::from_value(result.clone()).unwrap_or_else(|_| panic!("{result}"));
    assert_eq!(result["ephemeral"], false, "{result}");
    assert!(a.read(0, size) == expected, "the VM persisted reads what it stored");
    for page in [5, 210, 399] {
        assert!(maps_file_page(a.addr(page * ps)), "page {page} is private still");
    }
    assert_eq!(mapped_from(a.addr(7 * ps)).0, "00:00 0", "a page zeroed maps zeros");

    let (c, _c_serving) = versions.restore_from(version, "two");
    c.serve_maps();
    assert!(c.read(0, size) == expected, "the VM restored reads what was stored");
    for page in [5, 210, 399, 0] {
        let (at_a, at_c) = (a.addr(page * ps), c.addr(page * ps));
        assert!(maps_file_page(at_c), "page {page} is private in the VM restored");
        assert_eq!(mapped_from(at_a), mapped_from(at_c), "page {page} isn't shared");
    }
}

/// A VM process with no userfaultfd, as libmachine-firecracker is on macOS (board 15017), has its
/// whole memory listed before it may start, every page there with no fault, shared with a VM
/// filled lazily; its persist sends the pages it stored, which the version holds, and maps them
/// anew from it, shared again.
#[test]
fn eager_vms_are_listed_whole_and_send_their_private_pages() {
    let ps = page_size();
    const PAGES: u64 = 400;
    let size = PAGES * ps;
    let mut image = Vec::with_capacity(size as usize);
    for page in 0..PAGES {
        image.extend(pattern(page as u8, ps as usize));
    }
    let versions = Versions::of(&image, 200..230);
    image[(200 * ps) as usize..(230 * ps) as usize].fill(0);
    let (a, a_serving) = versions.restore_eager("eager");
    let persisted = a.serve_maps();
    // Before any touch: every data page mapped from the arena, every hole zeros, nothing lazy;
    // in memory only once touched, the kernel's fault, with nothing installed by the backend.
    for page in [0, 150, 340, 399] {
        let (file, _) = mapped_from(a.addr(page * ps));
        assert_ne!(file, "00:00 0", "page {page} isn't mapped from the arena as it starts");
        assert!(!installed(a.addr(page * ps)), "page {page} was installed");
    }
    assert_eq!(mapped_from(a.addr(210 * ps)).0, "00:00 0", "a hole maps zeros");
    assert!(a.read(0, size) == image, "the VM's memory holds the image");
    for page in [0, 150, 340, 399] {
        assert!(maps_file_page(a.addr(page * ps)), "page {page} isn't the arena's once read");
    }
    // Its parts pinned: nothing evicts what it maps, which nothing would fault in again.
    cladefs_core::cache::evict_least_used(None, |_| false);
    for page in [0, 150, 340, 399] {
        assert!(resident(a.addr(page * ps)), "page {page} was evicted under the eager VM");
    }
    assert!(a.read(0, size) == image, "the VM's memory holds the image after an eviction");
    let (b, _b_serving) = versions.restore("lazy");
    b.serve_maps();
    assert!(b.read(0, size) == image, "the lazy VM's memory holds the image");
    assert_eq!(mapped_from(a.addr(150 * ps)), mapped_from(b.addr(150 * ps)), "not shared");

    let mut expected = image.clone();
    for (page, bytes) in [(5, pattern(0xa5, ps as usize)), (210, pattern(0x77, ps as usize))] {
        a.store(page * ps, &bytes);
        expected[(page * ps) as usize..((page + 1) * ps) as usize].copy_from_slice(&bytes);
    }
    assert!(!maps_file_page(a.addr(5 * ps)), "a store wrote the shared page");
    let result = a.persist(&persisted);
    let version: cladefs_core::CellVersion =
        serde_json::from_value(result.clone()).unwrap_or_else(|_| panic!("{result}"));
    assert!(a.read(0, size) == expected, "the VM persisted reads what it stored");
    for page in [5, 210] {
        assert!(maps_file_page(a.addr(page * ps)), "page {page} is private still");
    }

    let (c, _c_serving) = versions.restore_from(version, "restored");
    c.serve_maps();
    assert!(c.read(0, size) == expected, "the VM restored reads what was stored");
    assert_eq!(mapped_from(a.addr(5 * ps)), mapped_from(c.addr(5 * ps)), "page 5 isn't shared");

    // Once the eager VM exits, its parts are unpinned and evictable again even though an
    // eviction ran while they were pinned.
    a.stream.shutdown(std::net::Shutdown::Both).unwrap();
    drop(a);
    let _ = a_serving.join();
    assert!(
        cladefs_core::cache::evict_least_used(None, |_| false) > 0,
        "parts stayed un-evictable after the eager VM exited"
    );
}

/// A rejected eager persist (invalid second run) must not leave its first run's writes staged in
/// the memory cell's BlockDevice for a later successful persist to commit (review 242 finding 1261).
#[test]
fn failed_eager_persist_does_not_leak_staged_writes() {
    use std::os::unix::fs::FileExt as _;
    let ps = page_size();
    const PAGES: u64 = 16;
    let size = PAGES * ps;
    let mut image = Vec::with_capacity(size as usize);
    for page in 0..PAGES {
        image.extend(pattern(page as u8 + 1, ps as usize));
    }
    let versions = Versions::of(&image, 0..0);
    let (a, _a_serving) = versions.restore_eager("eager-rollback");
    let persisted = a.serve_maps();

    // Send a malformed private-pages file: run 0 overwrites page 0 with 0xee, run 1 is past end.
    let bad = tempfile::tempfile().unwrap();
    let mut tbl = Vec::new();
    for (off, len) in [(0u64, ps), (size, ps)] {
        tbl.extend_from_slice(&off.to_le_bytes());
        tbl.extend_from_slice(&len.to_le_bytes());
    }
    bad.write_all_at(&tbl, 0).unwrap();
    let data_at = protocol::private_bytes_at(2, ps);
    bad.write_all_at(&vec![0xee; ps as usize], data_at).unwrap();
    bad.set_len(data_at + 2 * ps).unwrap();
    let req = FromVmm::Persist { id: None, private: Some(protocol::PrivatePages { runs: 2 }) };
    protocol::send(&a.stream, &req, &[bad.as_raw_fd()]).unwrap();
    let err = persisted.recv().unwrap();
    assert!(err.get("error").is_some(), "malformed persist succeeded: {err}");

    // Now persist legitimately after writing only page 1: page 0 must keep its original bytes.
    let mut expected = image.clone();
    let new_page1 = pattern(0xdd, ps as usize);
    a.store(ps, &new_page1);
    expected[ps as usize..(2 * ps) as usize].copy_from_slice(&new_page1);
    let ok = a.persist(&persisted);
    let version: cladefs_core::CellVersion =
        serde_json::from_value(ok.clone()).unwrap_or_else(|_| panic!("{ok}"));
    let (b, _b_serving) = versions.restore_from(version, "after-rollback");
    b.serve_maps();
    assert!(b.read(0, size) == expected, "failed persist leaked writes into later snapshot");
}

/// `apply_diff_files` overlays sparse diff files onto a forked memory cell before serving: later
/// diffs overwrite earlier ones, zero pages become holes, unallocated diff holes keep base bytes,
/// and wrong-sized diffs are refused before mutating the cell (board 14631).
#[test]
fn apply_diff_files_overlays_sparse_diffs_before_serving() {
    use std::os::unix::fs::FileExt as _;
    let ps = page_size();
    const PAGES: u64 = 8;
    let size = PAGES * ps;
    let mut base = Vec::with_capacity(size as usize);
    for page in 0..PAGES {
        base.extend(pattern(page as u8 + 1, ps as usize));
    }
    let versions = Versions::of(&base, 6..7);
    base[(6 * ps) as usize..(7 * ps) as usize].fill(0);

    let dir = tempfile::tempdir().unwrap();
    let diff1 = dir.path().join("diff1.mem");
    let diff2 = dir.path().join("diff2.mem");
    let bad = dir.path().join("bad.mem");

    // diff1 writes pages 1 (0xaa), 2 (0xbb), and 6 (0xcc, over a base hole).
    {
        let f = File::create(&diff1).unwrap();
        f.set_len(size).unwrap();
        f.write_all_at(&pattern(0xaa, ps as usize), ps).unwrap();
        f.write_all_at(&pattern(0xbb, ps as usize), 2 * ps).unwrap();
        f.write_all_at(&pattern(0xcc, ps as usize), 6 * ps).unwrap();
    }
    // diff2 overwrites page 2 with 0xdd and zeroes page 3 (must become a hole).
    {
        let f = File::create(&diff2).unwrap();
        f.set_len(size).unwrap();
        f.write_all_at(&pattern(0xdd, ps as usize), 2 * ps).unwrap();
        f.write_all_at(&vec![0u8; ps as usize], 3 * ps).unwrap();
    }
    {
        let f = File::create(&bad).unwrap();
        f.set_len(size / 2).unwrap();
    }

    let fork = versions.dir.path().join("diffs");
    MemoryCell::open_forked(&versions.socket, &fork, versions.version, size)
        .unwrap()
        .close()
        .unwrap();
    let tenant = default_tenant().unwrap();
    let arena = tenant.memory_arena().clone();
    let embedded = tenant
        .daemon()
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(tenant.daemon(), &fork, arena))
        .unwrap();
    // Refused before mutating when any diff file has a mismatched size or is a FIFO (non-blocking).
    assert_eq!(
        super::open_diff_files(&embedded, &[diff1.clone(), bad]).unwrap_err(),
        cladefs_core::Errno::EINVAL
    );
    let fifo = dir.path().join("diff.fifo");
    let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: Valid NUL-terminated path in a temporary test directory.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(
        super::open_diff_files(&embedded, &[fifo]).unwrap_err(),
        cladefs_core::Errno::EINVAL,
        "FIFO diff path must be rejected immediately without blocking"
    );
    let diffs = super::open_diff_files(&embedded, &[diff1, diff2]).unwrap();
    assert!(diffs.is_some());

    let socket = versions.dir.path().join("diffs.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let listening = super::Listening { listener, socket: socket.clone() };
    let serving =
        super::serve_with_diffs(listening, tenant, embedded, super::Limits::default(), diffs);
    let vmm = std::sync::Arc::new(FakeVmm::start(&socket, size));
    let _maps = vmm.serve_maps();

    let mut expected = base;
    expected[ps as usize..(2 * ps) as usize].copy_from_slice(&pattern(0xaa, ps as usize));
    expected[(2 * ps) as usize..(3 * ps) as usize].copy_from_slice(&pattern(0xdd, ps as usize));
    expected[(3 * ps) as usize..(4 * ps) as usize].fill(0);
    expected[(6 * ps) as usize..(7 * ps) as usize].copy_from_slice(&pattern(0xcc, ps as usize));
    assert!(vmm.read(0, size) == expected, "diff overlay bytes mismatch");
    // Page 3 was explicitly zeroed by diff2, so it maps anonymous zeros (not arena file).
    assert_eq!(mapped_from(vmm.addr(3 * ps)).0, "00:00 0", "zeroed diff page isn't a hole");
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm);
    assert_eq!(serving.join().unwrap(), Ok(()));

    // A RAM-sized diff onto an image with trailing pmem window + record bytes (image_size > ram_len)
    // must NOT write anything before handshake validation; a mismatched handshake leaves the cell
    // completely untouched, and a matching handshake overlays RAM while preserving trailing bytes
    // (hotbed review 259 finding 1411).
    let ram_len = 4 * ps;
    let ram_diff = dir.path().join("ram-only.mem");
    {
        let f = File::create(&ram_diff).unwrap();
        f.set_len(ram_len).unwrap();
        f.write_all_at(&pattern(0xee, ps as usize), ps).unwrap();
    }
    let win_fork = versions.dir.path().join("diffs-win");
    MemoryCell::open_forked(&versions.socket, &win_fork, versions.version, size)
        .unwrap()
        .close()
        .unwrap();
    let tenant2 = default_tenant().unwrap();
    let embedded2 = tenant2
        .daemon()
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(
            tenant2.daemon(),
            &win_fork,
            tenant2.memory_arena().clone(),
        ))
        .unwrap();
    let diffs2 = super::open_diff_files(&embedded2, &[ram_diff.clone()]).unwrap();
    assert!(diffs2.is_some());
    // Handshake with wrong RAM length (`size` instead of `ram_len`) must be refused BEFORE writing.
    let bad_sock = versions.dir.path().join("diffs-bad-ram.sock");
    let bad_listener = UnixListener::bind(&bad_sock).unwrap();
    let bad_serving = super::serve_with_diffs(
        super::Listening { listener: bad_listener, socket: bad_sock.clone() },
        tenant2.clone(),
        embedded2.clone(),
        super::Limits::default(),
        diffs2,
    );
    let bad_stream = UnixStream::connect(&bad_sock).unwrap();
    let bad_handshake = FromVmm::Handshake {
        regions: vec![GuestRegion {
            base_host_virt_addr: ps,
            size: size as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        }],
    };
    protocol::send(&bad_stream, &bad_handshake, &[]).unwrap();
    drop(bad_stream);
    assert!(bad_serving.join().unwrap().is_err(), "wrong RAM len handshake must fail");
    // Cell must remain untouched (page 1 still has base pattern(2), not 0xee).
    let blocks2 = super::handler::open_blocks(&embedded2).unwrap();
    let mut p1 = vec![0u8; ps as usize];
    blocks2.read(ps, &mut p1).unwrap();
    assert_eq!(p1, pattern(2, ps as usize), "rejected handshake must not mutate cell");

    // Matching RAM-length handshake applies the diff to [0, ram_len) and preserves trailing pages.
    let diffs3 = super::open_diff_files(&embedded2, &[ram_diff]).unwrap();
    let ok_sock = versions.dir.path().join("diffs-ok-ram.sock");
    let ok_listener = UnixListener::bind(&ok_sock).unwrap();
    let ok_serving = super::serve_with_diffs(
        super::Listening { listener: ok_listener, socket: ok_sock.clone() },
        tenant2,
        embedded2.clone(),
        super::Limits::default(),
        diffs3,
    );
    let vmm2 = std::sync::Arc::new(FakeVmm::start(&ok_sock, ram_len));
    let _maps2 = vmm2.serve_maps();
    assert_eq!(vmm2.read(ps, 2 * ps), pattern(0xee, ps as usize));
    let _ = vmm2.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm2);
    assert_eq!(ok_serving.join().unwrap(), Ok(()));
    let mut p5 = vec![0u8; ps as usize];
    blocks2.read(5 * ps, &mut p5).unwrap();
    assert_eq!(p5, pattern(6, ps as usize));
}

/// Board 15224: fresh boots (`image == 0`) list guest RAM as a single contiguous `Entry::Zeros`
/// (avoiding per-680 KiB `Entry::Lazy` UFFD faults on first touch while `persist` still captures
/// dirty pages), sparse restores list empty top-level radix slots as `Entry::Zeros` and populated
/// slots as `Entry::Lazy` on `node_bytes` boundaries, and partially populated single-node images
/// keep the entire node `Entry::Lazy` so a write to a hole page cannot be clobbered by a later
/// `map_node` fault.
#[test]
fn fresh_boot_and_sparse_restore_list_empty_ram_as_zeros() {
    let ps = page_size();
    // 2 MiB (> 680 KiB leaf node, so height == 2 with 680 KiB top-level slots).
    let size = 2 << 20;
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 1..4);
    let tenant = default_tenant().unwrap();
    let arena = tenant.memory_arena().clone();

    // 1. Fresh empty memory cell (`image == 0` via raw DaemonConnection::open_memory).
    let fresh_dir = versions.dir.path().join("fresh");
    drop(
        cladefs_wire::DaemonConnection::connect(&versions.socket)
            .unwrap()
            .open_memory(&fresh_dir, size)
            .unwrap(),
    );
    let embedded = tenant
        .daemon()
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(tenant.daemon(), &fresh_dir, arena))
        .unwrap();
    let sock = versions.dir.path().join("fresh.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let serving = super::serve(
        super::Listening { listener, socket: sock.clone() },
        tenant.clone(),
        embedded.clone(),
        super::Limits::default(),
    );

    // Connect with a real userfaultfd and inspect the exact handshake map entries.
    let base = reserve(size);
    let uffd = userfaultfd();
    let stream = UnixStream::connect(&sock).unwrap();
    let handshake = FromVmm::Handshake {
        regions: vec![GuestRegion {
            base_host_virt_addr: base.as_ptr() as u64,
            size: size as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        }],
    };
    protocol::send(&stream, &handshake, &[uffd.as_raw_fd()]).unwrap();
    let vmm = FakeVmm {
        base,
        size,
        windows: Vec::new(),
        uffd: Some(uffd),
        wp: false,
        stream,
        window_maps: std::sync::atomic::AtomicUsize::new(0),
        last_file_offset: std::sync::atomic::AtomicU64::new(u64::MAX),
    };
    let (msg, fds) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    match msg {
        ToVmm::Map { id, region: 0, entries } => {
            assert_eq!(
                entries,
                vec![Entry::Zeros { offset: 0, len: size }],
                "fresh boot must list empty RAM as contiguous Entry::Zeros"
            );
            vmm.apply(id, 0, &entries, &fds);
        }
        other => panic!("expected initial Map, got {other:?}"),
    }
    assert!(matches!(protocol::recv::<ToVmm>(&vmm.stream).unwrap().0, ToVmm::Ready));

    // Write a single page at offset 0 (zero UFFD faults) and persist; verify the dirty page was
    // saved into the cell and remapped shared.
    let vmm = std::sync::Arc::new(vmm);
    let persisted = vmm.serve_maps();
    let page0 = pattern(0x77, ps as usize);
    vmm.store(0, &page0);
    let result = vmm.persist(&persisted);
    assert!(result.get("error").is_none(), "persist failed: {result}");
    assert_eq!(vmm.read(0, ps), page0);
    assert!(maps_file_page(vmm.addr(0)), "persisted page 0 should be remapped shared");
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm);
    assert_eq!(serving.join().unwrap(), Ok(()));
    // SAFETY: `base` was reserved by `reserve(size)` above and the backend has exited.
    unsafe { libc::munmap(base.as_ptr().cast(), size as usize) };

    // 2. Reopen the persisted sparse cell (only page 0 of 2 MiB is populated): initial map must
    // list the populated first node (`node_bytes` rounded up to whole host pages) as Entry::Lazy
    // and the trailing empty nodes as Entry::Zeros. Apply the map, write immediately on the Zeros
    // side before faulting on the Lazy side, and verify both pages stay intact (review 263 finding
    // 1443).
    let expected_split =
        super::handler::open_blocks(&embedded).unwrap().node_bytes().next_multiple_of(ps);
    assert!(expected_split < size && expected_split.is_multiple_of(ps));
    let sock2 = versions.dir.path().join("sparse.sock");
    let listener2 = UnixListener::bind(&sock2).unwrap();
    let serving2 = super::serve(
        super::Listening { listener: listener2, socket: sock2.clone() },
        tenant.clone(),
        embedded,
        super::Limits::default(),
    );
    let base2 = reserve(size);
    let uffd2 = userfaultfd();
    let stream2 = UnixStream::connect(&sock2).unwrap();
    let handshake2 = FromVmm::Handshake {
        regions: vec![GuestRegion {
            base_host_virt_addr: base2.as_ptr() as u64,
            size: size as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        }],
    };
    protocol::send(&stream2, &handshake2, &[uffd2.as_raw_fd()]).unwrap();
    let vmm2 = FakeVmm {
        base: base2,
        size,
        windows: Vec::new(),
        uffd: Some(uffd2),
        wp: false,
        stream: stream2,
        window_maps: std::sync::atomic::AtomicUsize::new(0),
        last_file_offset: std::sync::atomic::AtomicU64::new(u64::MAX),
    };
    let (msg2, fds2) = protocol::recv::<ToVmm>(&vmm2.stream).unwrap();
    match msg2 {
        ToVmm::Map { id, region: 0, entries } => {
            assert_eq!(
                entries,
                vec![
                    Entry::Lazy { offset: 0, len: expected_split },
                    Entry::Zeros { offset: expected_split, len: size - expected_split },
                ],
                "sparse restore must split on the exact host-page-aligned map_node boundary"
            );
            vmm2.apply(id, 0, &entries, &fds2);
        }
        other => panic!("expected sparse Map, got {other:?}"),
    }
    assert!(matches!(protocol::recv::<ToVmm>(&vmm2.stream).unwrap().0, ToVmm::Ready));
    let vmm2 = std::sync::Arc::new(vmm2);
    let _maps2 = vmm2.serve_maps();
    // Write on the Zeros side first, then fault node 0 on the Lazy side.
    let zeros_side_dirty = pattern(0x99, ps as usize);
    vmm2.store(expected_split, &zeros_side_dirty);
    assert_eq!(vmm2.read(0, ps), page0);
    assert_eq!(
        vmm2.read(expected_split, expected_split + ps),
        zeros_side_dirty,
        "write on Zeros side of sparse boundary was clobbered by map_node on Lazy side"
    );
    let _ = vmm2.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm2);
    assert_eq!(serving2.join().unwrap(), Ok(()));
    // SAFETY: `base2` was reserved by `reserve(size)` above and the backend has exited.
    unsafe { libc::munmap(base2.as_ptr().cast(), size as usize) };

    // 3. Multi-region aggregate RAM budget enforcement (review 263 finding 1442): two 3-node RAM
    // regions each populated only in their middle node would each produce [Zeros, Lazy, Zeros]
    // (6 entries total), exceeding budget=5; the second region must collapse to a single Lazy so
    // total handshake mappings stay within budget.
    let region_len = (3 * expected_split).next_multiple_of(ps);
    let total_len = 2 * region_len;
    let multi_dir = versions.dir.path().join("multi-budget");
    drop(
        cladefs_wire::DaemonConnection::connect(&versions.socket)
            .unwrap()
            .open_memory(&multi_dir, total_len)
            .unwrap(),
    );
    let multi_embedded = tenant
        .daemon()
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &multi_dir,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    {
        let blocks = super::handler::open_blocks(&multi_embedded).unwrap();
        blocks.resize(total_len).unwrap();
        blocks.write(expected_split, &pattern(0x51, ps as usize)).unwrap();
        blocks.write(region_len + expected_split, &pattern(0x52, ps as usize)).unwrap();
        blocks.flush().unwrap();
    }
    let multi_sock = versions.dir.path().join("multi-budget.sock");
    let multi_listener = UnixListener::bind(&multi_sock).unwrap();
    let multi_limits = super::Limits {
        mappings: super::Budget { memory: 5, windows: 32 },
        ..super::Limits::default()
    };
    let multi_serving = super::serve(
        super::Listening { listener: multi_listener, socket: multi_sock.clone() },
        tenant,
        multi_embedded,
        multi_limits,
    );
    let base_a = reserve(region_len);
    let base_b = reserve(region_len);
    let uffd_m = userfaultfd();
    let stream_m = UnixStream::connect(&multi_sock).unwrap();
    let multi_handshake = FromVmm::Handshake {
        regions: vec![
            GuestRegion {
                base_host_virt_addr: base_a.as_ptr() as u64,
                size: region_len as usize,
                offset: 0,
                page_size: ps as usize,
                pmem_id: None,
                guest_phys_addr: None,
            },
            GuestRegion {
                base_host_virt_addr: base_b.as_ptr() as u64,
                size: region_len as usize,
                offset: region_len,
                page_size: ps as usize,
                pmem_id: None,
                guest_phys_addr: None,
            },
        ],
    };
    protocol::send(&stream_m, &multi_handshake, &[uffd_m.as_raw_fd()]).unwrap();
    let mut total_entries = 0usize;
    for expected_region in 0..2 {
        match protocol::recv::<ToVmm>(&stream_m).unwrap().0 {
            ToVmm::Map { id, region, entries } => {
                assert_eq!(region, expected_region);
                total_entries += entries.len();
                if expected_region == 1 {
                    assert_eq!(
                        entries,
                        vec![Entry::Lazy { offset: 0, len: region_len }],
                        "second RAM region must collapse to stay within aggregate RAM budget"
                    );
                }
                protocol::send(&stream_m, &FromVmm::Mapped { id }, &[]).unwrap();
            }
            other => panic!("expected Map for region {expected_region}, got {other:?}"),
        }
    }
    assert!(
        total_entries <= 5,
        "aggregate handshake RAM entries {total_entries} exceeded budget 5"
    );
    assert!(matches!(protocol::recv::<ToVmm>(&stream_m).unwrap().0, ToVmm::Ready));
    let _ = stream_m.shutdown(std::net::Shutdown::Both);
    drop(stream_m);
    drop(uffd_m);
    assert_eq!(multi_serving.join().unwrap(), Ok(()));
    // SAFETY: `base_a` and `base_b` were reserved above and the backend has exited.
    unsafe {
        libc::munmap(base_a.as_ptr().cast(), region_len as usize);
        libc::munmap(base_b.as_ptr().cast(), region_len as usize);
    }

    // 4. Single-node image with internal holes (16 pages, holes at 1..4): writing to hole page 2
    // before touching populated page 0 must not be clobbered when node 0 is mapped.
    let (vmm3, serving3) = versions.restore("hole-write-preserved");
    let _maps3 = vmm3.serve_maps();
    let dirty = pattern(0xCC, ps as usize);
    vmm3.store(2 * ps, &dirty);
    assert_eq!(vmm3.read(0, ps), pattern(1, ps as usize));
    assert_eq!(vmm3.read(2 * ps, 3 * ps), dirty, "write to hole page was clobbered by map_node");
    let _ = vmm3.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm3);
    assert_eq!(serving3.join().unwrap(), Ok(()));
}

/// This process's pidfd, as a stream's server takes its VM process's (`SO_PEERPIDFD`).
fn own_pidfd() -> std::os::fd::OwnedFd {
    // SAFETY: pidfd_open of this process, whose descriptor this process owns at once.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
    assert!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    // SAFETY: The descriptor just made.
    unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) }
}

/// How many mappings of this process's are in the `len` bytes at `addr`, as /proc/self/maps says:
/// the VM process's, the test's own, which its kernel merges where it can.
fn mappings_in(addr: usize, len: u64) -> usize {
    let end = addr + len as usize;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    (maps.lines())
        .filter(|line| {
            let (start, stop) = line.split_whitespace().next().unwrap().split_once('-').unwrap();
            let (start, stop) = (
                usize::from_str_radix(start, 16).unwrap(),
                usize::from_str_radix(stop, 16).unwrap(),
            );
            start < end && stop > addr
        })
        .count()
}

/// Board 14703: a VM whose image is fragmented past its guest memory's budget is served, each node
/// whose runs would pass it written again, whole, its mappings within the budget; and a persist
/// whose stores fragment a node again writes it again too, the version it makes reading what the
/// VM did.
#[test]
fn guest_memory_past_its_budget_is_written_again() {
    let ps = page_size();
    const PAGES: u64 = 400;
    let size = PAGES * ps;
    let mut image: Vec<u8> = (0..PAGES).flat_map(|page| pattern(page as u8, ps as usize)).collect();
    // Every other page a hole: each node of the image's tree a run a page.
    let holes: Vec<_> = (0..PAGES).step_by(2).map(|page| page..page + 1).collect();
    let versions = Versions::of_holes(&image, holes.clone());
    for hole in &holes {
        image[(hole.start * ps) as usize..(hole.end * ps) as usize].fill(0);
    }
    let budget = super::Budget { memory: 32, windows: 32 };
    let limits =
        super::Limits { persist: PERSIST_DEADLINE, mappings: budget, ..super::Limits::default() };
    let (vmm, _serving) = versions.restore_limited(versions.version, "one", &[], limits);
    let persisted = vmm.serve_maps();
    assert!(vmm.read(0, size) == image, "the VM's memory holds the image");
    let mapped = mappings_in(vmm.addr(0), size);
    assert!(mapped <= budget.memory, "{mapped} mappings, past {}", budget.memory);

    let mut expected = image.clone();
    for page in (1..PAGES).step_by(2) {
        let bytes = pattern(0xc0 ^ page as u8, ps as usize);
        vmm.store(page * ps, &bytes);
        expected[(page * ps) as usize..((page + 1) * ps) as usize].copy_from_slice(&bytes);
    }
    let result = vmm.persist(&persisted);
    let version: cladefs_core::CellVersion =
        serde_json::from_value(result.clone()).unwrap_or_else(|_| panic!("{result}"));
    assert!(vmm.read(0, size) == expected, "the VM persisted reads what it stored");
    let mapped = mappings_in(vmm.addr(0), size);
    assert!(mapped <= budget.memory, "{mapped} mappings after a persist, past {}", budget.memory);
    let (restored, _restored_serving) = versions.restore_limited(version, "two", &[], limits);
    restored.serve_maps();
    assert!(restored.read(0, size) == expected, "the VM restored reads what was stored");
}

/// What a VM process of the test's in a process of its own does ([`child_vmm`]): its role, then
/// what it needs, `:` apart.
const CHILD_VMM: &str = "CLADEFSD_TEST_CHILD_VMM";

/// A VM process of the test's in a process of its own, this test run again as a child, which its
/// environment says what to do ([`CHILD_VMM`]):
/// - `connect:SOCKET`: connects, and waits until killed.
/// - `persist-stalls:SIZE:SOCKET`: a VM process of `SIZE` bytes of guest memory, which stores to
///   a page, asks for a persist, and answers no map after: until killed.
#[test]
#[ignore = "a VM process of the tests', which they run as a child"]
fn child_vmm() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let role = std::env::var(CHILD_VMM).expect("a child VM process's role");
    let (role, args) = role.split_once(':').unwrap();
    match role {
        "connect" => {
            let _stream = UnixStream::connect(args).unwrap();
            loop {
                std::thread::park();
            }
        }
        "persist-stalls" => {
            let (size, socket) = args.split_once(':').unwrap();
            let vmm = std::sync::Arc::new(FakeVmm::start(Path::new(socket), size.parse().unwrap()));
            let stalled = std::sync::Arc::new(AtomicBool::new(false));
            let (server, stalls) = (vmm.clone(), stalled.clone());
            std::thread::spawn(move || {
                while let Ok((message, fds)) = protocol::recv::<ToVmm>(&server.stream) {
                    match message {
                        ToVmm::Map { .. } if stalls.load(Ordering::Acquire) => {}
                        ToVmm::Map { id, region, entries } => {
                            server.apply(id, region, &entries, &fds)
                        }
                        other => panic!("{other:?} before the persist's maps"),
                    }
                }
            });
            // A page of its own to persist, its fault served.
            vmm.store(0, &[1]);
            stalled.store(true, Ordering::Release);
            protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[])
                .unwrap();
            loop {
                std::thread::park();
            }
        }
        "eager-disconnect" => {
            use std::io::{Read, Write};
            let mut parts = args.splitn(3, ':');
            let size: u64 = parts.next().unwrap().parse().unwrap();
            let ctl_path = parts.next().unwrap();
            let backend_path = parts.next().unwrap();
            let vmm = FakeVmm::start_eager(Path::new(backend_path), size);
            let ps = page_size();
            assert_eq!(vmm.read(0, ps), vec![0x11u8; ps as usize]);
            // Disconnect the memory backend socket while retaining our `MAP_PRIVATE` mapping.
            vmm.stream.shutdown(std::net::Shutdown::Both).unwrap();
            let mut ctl = UnixStream::connect(ctl_path).unwrap();
            let mapped_offset = vmm.last_file_offset.load(std::sync::atomic::Ordering::Acquire);
            assert_ne!(mapped_offset, u64::MAX, "eager VM received no Entry::File mapping");
            ctl.write_all(b"D").unwrap();
            ctl.write_all(&mapped_offset.to_le_bytes()).unwrap();
            let mut cmd = [0u8; 1];
            ctl.read_exact(&mut cmd).unwrap();
            assert_eq!(cmd[0], b'C');
            // Re-read our still-open `MAP_PRIVATE` mapping (checking offset 0 and page 1 — the
            // latter wasn't faulted before disconnect so it would minor-fault from the memfd if
            // the offset were reused!). Note: `vmm.read(at, end)` takes start..end offsets.
            let first = vmm.read(0, 16);
            let second = vmm.read(ps, ps + 16);
            ctl.write_all(&first).unwrap();
            ctl.write_all(&second).unwrap();
            // Wait for parent to tell us to exit cleanly.
            let _ = ctl.read_exact(&mut cmd);
        }
        "commit-vq-exit" => {
            use std::io::{Read, Write};
            let mut parts = args.splitn(4, ':');
            let ram_size: u64 = parts.next().unwrap().parse().unwrap();
            let disk_size: u64 = parts.next().unwrap().parse().unwrap();
            let ctl_path = parts.next().unwrap();
            let backend_path = parts.next().unwrap();
            let ps = page_size();
            let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
                Path::new(backend_path),
                ram_size,
                &[("root", disk_size)],
            ));
            let (cq_tx, cq_rx) = std::sync::mpsc::channel();
            {
                let vmm_reader = std::sync::Arc::clone(&vmm);
                std::thread::spawn(move || {
                    while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                        match message {
                            ToVmm::Map { id, region, entries } => {
                                vmm_reader.apply(id, region, &entries, &fds);
                            }
                            ToVmm::CommitQueueAttached { .. }
                            | ToVmm::CommitQueueRefused { .. }
                            | ToVmm::CommitQueueState { .. } => {
                                let _ = cq_tx.send(message);
                            }
                            ToVmm::Persisted { .. } | ToVmm::Ready => {}
                        }
                    }
                });
            }
            // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
            let kick_fd = unsafe {
                std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(
                    0,
                    libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
                ))
            };
            // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
            let call_fd = unsafe {
                std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(
                    0,
                    libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
                ))
            };
            // Fault in ring pages so `AttachCommitQueue` succeeds cleanly.
            let qsize: u16 = 8;
            let desc_gpa = 0u64;
            let avail_gpa = ps;
            let used_gpa = 2 * ps;
            let _ = vmm.read(0, 3 * ps);
            protocol::send(
                &vmm.stream,
                &FromVmm::AttachCommitQueue {
                    id: 1,
                    device: "root".into(),
                    size: qsize,
                    desc_table: desc_gpa,
                    avail_ring: avail_gpa,
                    used_ring: used_gpa,
                    next_avail: 0,
                    next_used: 0,
                },
                &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
            )
            .unwrap();
            assert_eq!(
                cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
                ToVmm::CommitQueueAttached { id: 1 }
            );
            // Hand a duplicate of our memory-backend Unix socket to the parent via SCM_RIGHTS so
            // the parent can keep the socket open (`Vm.gone == false`) after this child VMM exits,
            // deterministically exercising the teardown race (board 15816).
            let mut ctl = UnixStream::connect(ctl_path).unwrap();
            protocol::send(&ctl, &ToVmm::Ready, &[vmm.stream.as_raw_fd()]).unwrap();
            ctl.write_all(b"R").unwrap();
            // Wait until the parent has attached the disk and tells us to exit.
            let mut go = [0u8; 1];
            let _ = ctl.read_exact(&mut go);
            std::process::exit(0);
        }
        _ => panic!("a child VM process's role: {role}"),
    }
}

/// A [`child_vmm`] running: killed and reaped as it is dropped, a test failing included.
struct ChildVmm(std::process::Child);

impl Drop for ChildVmm {
    fn drop(&mut self) {
        // Gone already, if the test waited for it.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs [`child_vmm`] in a process of its own, as `role` says.
fn child_vmm_as(role: &str) -> ChildVmm {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "memory_backend::tests::child_vmm", "--ignored", "--nocapture"])
        .env(CHILD_VMM, role)
        .spawn()
        .unwrap();
    ChildVmm(child)
}

/// The exit of `vmm`, which must come within `within`: waited for on its pidfd.
fn exited_within(vmm: &mut ChildVmm, within: std::time::Duration) -> std::process::ExitStatus {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: pidfd_open of the child's PID, which it holds until reaped below.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, vmm.0.id(), 0) };
    assert!(pidfd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    // SAFETY: The descriptor just made.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
    let mut poll = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: Polls the pidfd, readable once the process exits.
    let polled = unsafe { libc::poll(&mut poll, 1, within.as_millis() as i32) };
    assert_eq!(polled, 1, "the VM process didn't exit within {within:?}");
    vmm.0.wait().unwrap()
}

/// What `serving` came to, which must come within `within`.
fn joined_within<T: Send + 'static>(
    serving: std::thread::JoinHandle<T>,
    within: std::time::Duration,
) -> T {
    let (joined, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || joined.send(serving.join().unwrap()));
    done.recv_timeout(within).expect("the memory backend didn't end")
}

/// A persist past its deadline kills the VM process, through its pidfd, and ends its memory
/// backend: here, one that answers none of the persist's maps.
#[test]
fn persists_past_their_deadline_kill_the_vm_process() {
    use std::os::unix::process::ExitStatusExt;
    let size = 16 * page_size();
    let versions = Versions::of(&pattern(9, size as usize), 0..0);
    let deadline = std::time::Duration::from_secs(3);
    let (backend, serving) = versions.serve_fork(versions.version, "one", deadline);
    let mut vmm = child_vmm_as(&format!("persist-stalls:{size}:{}", backend.display()));
    let status = exited_within(&mut vmm, 10 * deadline);
    assert_eq!(status.signal(), Some(libc::SIGKILL), "the VM process wasn't killed");
    let ended = joined_within(serving, 10 * deadline);
    assert_eq!(ended, Err("the VM process went".to_owned()));
}

/// A persist asked for as a map waits for its answer is served once the map is answered.
#[test]
fn persists_asked_as_a_map_waits_are_served_after_it() {
    let ps = page_size();
    let image = pattern(6, (16 * ps) as usize);
    let versions = Versions::of(&image, 0..0);
    let (vmm, _serving) = versions.restore("one");
    let toucher = vmm.clone();
    let touched = std::thread::spawn(move || toucher.read(0, 1));
    let (map, fds) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Map { id, entries, .. } = map else { panic!("{map:?} in place of a map") };
    protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[]).unwrap();
    vmm.apply(id, 0, &entries, &fds);
    let persisted = vmm.serve_maps();
    assert_eq!(touched.join().unwrap(), [image[0]]);
    let result = persisted.recv().unwrap();
    let version: Result<cladefs_core::CellVersion, _> = serde_json::from_value(result.clone());
    assert!(version.is_ok(), "{result}");
}

/// A VM process's pidfd names it alone: gone, and reaped, so that another may take its PID, what
/// would read its memory is refused (`ESRCH`), as is killing it.
#[test]
fn peers_gone_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("peer.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut vmm = child_vmm_as(&format!("connect:{}", socket.display()));
    let (stream, _) = listener.accept().unwrap();
    let peer = super::peer::Peer::of(&stream).unwrap();
    peer.pagemap().expect("its pagemap, while it runs");
    vmm.0.kill().unwrap();
    vmm.0.wait().unwrap();
    let errno = |err: std::io::Error| err.raw_os_error();
    let mut byte = [0u8];
    assert_eq!(peer.read(page_size(), &mut byte).map_err(errno), Err(Some(libc::ESRCH)));
    assert_eq!(peer.pagemap().map(drop).map_err(errno), Err(Some(libc::ENOENT)));
    assert_eq!(peer.check().map_err(errno), Err(Some(libc::ESRCH)));
    assert_eq!(peer.kill().map_err(errno), Err(Some(libc::ESRCH)));
}

/// A listening no VM process comes to lets its memory cell go past its connect deadline, which
/// another may serve then, and its socket.
#[test]
fn listenings_no_vm_comes_to_let_their_cells_go() {
    let versions = Versions::of(&pattern(2, (16 * page_size()) as usize), 0..0);
    let path = versions.dir.path().join("one");
    MemoryCell::open_forked(&versions.socket, &path, versions.version, versions.size)
        .unwrap()
        .close()
        .unwrap();
    let tenant = default_tenant().unwrap();
    let embed = || {
        let arena = tenant.memory_arena().clone();
        let embedding = crate::embedded::embed_at(tenant.daemon(), &path, arena);
        tenant.daemon().runtime().handle().block_on(embedding)
    };
    let backend = versions.dir.path().join("one.sock");
    let listening = super::Listening {
        listener: UnixListener::bind(&backend).unwrap(),
        socket: backend.clone(),
    };
    let connect = std::time::Duration::from_secs(1);
    let limits = super::Limits { connect, ..super::Limits::default() };
    let serving = super::serve(listening, tenant.clone(), embed().unwrap(), limits);
    let ended = joined_within(serving, 30 * connect);
    assert_eq!(ended, Err("no VM process connected within 1s".to_owned()));
    assert!(!backend.exists(), "its socket is there still");
    embed().expect("the cell, let go, served again");
}

/// A drain ends a VM's memory backend, which lets its memory cell go, and shuts its socket: the
/// VM process sees it gone.
#[test]
fn drains_end_memory_backends() {
    let versions = Versions::of(&pattern(3, (16 * page_size()) as usize), 0..0);
    let (vmm, serving) = versions.restore("one");
    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon().clone();
    let within = std::time::Duration::from_secs(30);
    let drained = daemon.runtime().handle().block_on(crate::drain::drain_daemon(&daemon, within));
    assert_eq!(drained.map_err(|left| format!("{left:?}")), Ok(()));
    assert_eq!(joined_within(serving, within), Err("the daemon drains".to_owned()));
    let after = protocol::recv::<ToVmm>(&vmm.stream);
    assert!(matches!(after, Err(protocol::FrameError::Gone)), "{after:?}");
}

#[test]
fn audit_handshake_overflowing_pmem_sizes_panics_memory_backend() {
    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);

    // Case 1: Disjoint host VA ranges that pass the overlap check and overflow `u64` when
    // accumulating `at += size as u64` inside `image_layout` (review 281 finding 1619).
    let (socket, serving) = versions.serve_fork(versions.version, "overflow-sum", PERSIST_DEADLINE);
    let stream = UnixStream::connect(&socket).unwrap();
    let uffd = userfaultfd();
    let ram_end = 1u64 << 40;
    let regions = vec![
        GuestRegion {
            base_host_virt_addr: ps,
            size: (16 * ps) as usize,
            offset: ram_end - 16 * ps,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        },
        GuestRegion {
            base_host_virt_addr: 17 * ps,
            size: ((1u64 << 63) - 17 * ps) as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: Some("a".into()),
            guest_phys_addr: None,
        },
        GuestRegion {
            base_host_virt_addr: 1u64 << 63,
            size: ((1u64 << 63) - ps) as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: Some("b".into()),
            guest_phys_addr: None,
        },
    ];
    protocol::send(&stream, &FromVmm::Handshake { regions }, &[uffd.as_raw_fd()]).unwrap();
    let joined = serving.join().unwrap();
    let Err(err) = joined else {
        panic!("expected image_layout sum overflow refusal, got {joined:?}");
    };
    assert!(
        err.contains("overflows image layout"),
        "expected image_layout overflow refusal, got {err:?}"
    );
}

#[test]
fn audit_handshake_duplicate_pmem_id_is_refused() {
    let ps = page_size();
    let versions = Versions::of(&pattern(2, (16 * ps) as usize), 0..0);
    let (socket, serving) = versions.serve_fork(versions.version, "dup", PERSIST_DEADLINE);
    let base = reserve(16 * ps);
    let win_a = reserve(4 * ps);
    let win_b = reserve(4 * ps);
    let stream = UnixStream::connect(&socket).unwrap();
    let uffd = userfaultfd();
    let regions = vec![
        GuestRegion {
            base_host_virt_addr: base.as_ptr() as u64,
            size: (16 * ps) as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        },
        GuestRegion {
            base_host_virt_addr: win_a.as_ptr() as u64,
            size: (4 * ps) as usize,
            offset: 16 * ps,
            page_size: ps as usize,
            pmem_id: Some("dup".into()),
            guest_phys_addr: None,
        },
        GuestRegion {
            base_host_virt_addr: win_b.as_ptr() as u64,
            size: (4 * ps) as usize,
            offset: 20 * ps,
            page_size: ps as usize,
            pmem_id: Some("dup".into()),
            guest_phys_addr: None,
        },
    ];
    protocol::send(&stream, &FromVmm::Handshake { regions }, &[uffd.as_raw_fd()]).unwrap();
    // If accepted, the backend sends Map frames instead of closing with an error.
    let first = protocol::recv::<ToVmm>(&stream);
    drop(stream);
    let joined = serving.join().unwrap();
    assert!(
        joined.is_err() && matches!(first, Err(protocol::FrameError::Gone)),
        "duplicate pmem_id handshake must be refused before mapping; first={first:?}, joined={joined:?}"
    );
}

/// Regression test (review 242 finding 1261, commit 9d8c93e6a): a failed `Persist` (for example,
/// failing mid-scan in `keep_private_pages`) returns an error JSON and keeps the VM running, and
/// must discard uncommitted writes in `self.blocks`. When a page written during the failed persist
/// later reverts to the clean shared image (e.g. via `MADV_DONTNEED`), a subsequent successful
/// `Persist` must not flush those stale bytes into the new version.
#[test]
fn failed_persist_does_not_leak_uncommitted_writes_into_later_snapshot() {
    let ps = page_size();
    let image = pattern(0x11, (8 * ps) as usize);
    let versions = Versions::of(&image, 0..0);
    let (vmm, _serving) = versions.restore("leak");
    let persisted = vmm.serve_maps();

    // Dirty page 0 and page 2 (two separate runs).
    let stale_page0 = vec![0xAAu8; ps as usize];
    let dirty_page2 = vec![0xBBu8; ps as usize];
    vmm.store(0, &stale_page0);
    vmm.store(2 * ps, &dirty_page2);

    // Make page 2 unreadable so `keep_private_pages` writes page 0 into `self.blocks` and then
    // fails with EFAULT on page 2.
    assert_eq!(
        // SAFETY: `vmm`'s own guest memory mapping.
        unsafe {
            libc::mprotect(vmm.addr(2 * ps) as *mut libc::c_void, ps as usize, libc::PROT_NONE)
        },
        0
    );
    let first = vmm.persist(&persisted);
    assert!(first.get("error").is_some(), "expected first persist to fail, got {first}");

    // Restore page 2 permissions and discard page 0's private copy so live guest memory at page 0
    // reverts to the clean shared image (`image[..ps]`).
    assert_eq!(
        // SAFETY: `vmm`'s own guest memory mapping.
        unsafe {
            libc::mprotect(
                vmm.addr(2 * ps) as *mut libc::c_void,
                ps as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        },
        0
    );
    assert_eq!(
        // SAFETY: Discards private COW page 0 so it re-faults clean image bytes.
        unsafe {
            libc::madvise(vmm.addr(0) as *mut libc::c_void, ps as usize, libc::MADV_DONTNEED)
        },
        0
    );
    assert_eq!(
        vmm.read(0, ps),
        image[..ps as usize],
        "live VM page 0 must hold original clean image bytes before second persist"
    );

    // Second persist succeeds; restored VM must match the live VM's clean page 0, not the stale
    // 0xAA bytes left uncommitted in `self.blocks` by the failed first persist.
    let second = vmm.persist(&persisted);
    let version: cladefs_core::CellVersion =
        serde_json::from_value(second.clone()).unwrap_or_else(|_| panic!("{second}"));
    let (restored, _restored_serving) = versions.restore_from(version, "restored");
    restored.serve_maps();
    assert_eq!(
        restored.read(0, ps),
        image[..ps as usize],
        "restored page 0 was corrupted by stale uncommitted bytes from earlier failed persist"
    );
    assert_eq!(restored.read(2 * ps, 3 * ps), dirty_page2);
}

/// Reproducer: `Vm::connect` runs blocking `protocol::recv::<FromVmm>(&stream)` with no
/// `SO_RCVTIMEO` / `SO_SNDTIMEO` and no drain check once `accept_within` returns. A VM process
/// that connects and stalls before sending `Handshake` bypasses `limits.connect`, permanently
/// leaks the `"cladefsd memory"` thread, holds the `EmbeddedCell` write lock forever (`EBUSY`),
/// and wedges `drain_daemon` until the drain timeout expires (`Left { embedded: 1 }`).
#[test]
fn stalled_vm_before_handshake_must_respect_connect_deadline_and_drain() {
    let versions = Versions::of(&pattern(4, (16 * page_size()) as usize), 0..0);
    let path = versions.dir.path().join("stalled");
    MemoryCell::open_forked(&versions.socket, &path, versions.version, versions.size)
        .unwrap()
        .close()
        .unwrap();
    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon().clone();
    let arena = tenant.memory_arena().clone();
    let embedded = daemon
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(&daemon, &path, arena))
        .unwrap();
    let backend = versions.dir.path().join("stalled.sock");
    let listening = super::Listening {
        listener: UnixListener::bind(&backend).unwrap(),
        socket: backend.clone(),
    };
    let connect = std::time::Duration::from_millis(200);
    let limits = super::Limits { connect, ..super::Limits::default() };
    let serving = super::serve(listening, tenant.clone(), embedded, limits);

    // Connect and hold the socket open without sending a Handshake frame.
    let stalled_stream = UnixStream::connect(&backend).unwrap();

    // Wait well past `limits.connect` and attempt to drain the daemon.
    std::thread::sleep(std::time::Duration::from_millis(600));
    let drained = daemon
        .runtime()
        .handle()
        .block_on(crate::drain::drain_daemon(&daemon, std::time::Duration::from_secs(1)));

    // Close the stalled socket before asserting so the leaked thread can unwind when the test fails.
    drop(stalled_stream);
    let _ = joined_within(serving, std::time::Duration::from_secs(5));

    assert!(
        drained.is_ok(),
        "drain_daemon must not wedge when a connecting VM stalls before Handshake past \
         limits.connect; got {drained:?}"
    );
}

/// Regression test (review 281 finding 1609): `recv_within` must preserve partial progress across
/// `WouldBlock` while enforcing the absolute `limits.connect` deadline — a slow trickle past
/// `limits.connect` fails promptly, while a valid frame split by >200 ms within `limits.connect`
/// still succeeds.
#[test]
fn partial_handshake_frame_enforces_absolute_connect_deadline() {
    use std::io::Write as _;

    let ps = page_size();
    let versions = Versions::of(&pattern(5, (16 * ps) as usize), 0..0);
    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon().clone();
    let arena = tenant.memory_arena().clone();

    // Case 1: Trickling a partial header/body past `limits.connect` must fail at `limits.connect`.
    let path1 = versions.dir.path().join("trickle");
    MemoryCell::open_forked(&versions.socket, &path1, versions.version, versions.size)
        .unwrap()
        .close()
        .unwrap();
    let embedded1 = daemon
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(&daemon, &path1, arena.clone()))
        .unwrap();
    let sock1 = versions.dir.path().join("trickle.sock");
    let connect_limit = std::time::Duration::from_millis(400);
    let serving1 = super::handler::serve_timed(
        super::Listening { listener: UnixListener::bind(&sock1).unwrap(), socket: sock1.clone() },
        tenant.clone(),
        embedded1,
        super::Limits { connect: connect_limit, ..super::Limits::default() },
    );
    let mut s1 = UnixStream::connect(&sock1).unwrap();
    // Send the 4-byte frame header synchronously, then continuously trickle 1 byte every 25 ms for
    // up to 5 s (200 bytes << 1024 claimed) on a peer thread while waiting for `serving1` to time
    // out within 2 s. Checking `sent >= 3`, `sent < 200`, `max_gap < connect_limit`,
    // `final_gap < connect_limit`, and `server_elapsed` near `connect_limit` (using both start and
    // end timestamps captured inside the serving thread around `Vm::connect`) proves the peer
    // stayed actively sending with sub-deadline gaps while `serving1` enforced the configured
    // absolute connect deadline (review 283 #1640, review 286 #1647, review 291 #1686, review 293
    // #1712, review 294 #1716).
    s1.write_all(&1024u32.to_le_bytes()).unwrap();
    let stop_trickle = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_trickle_peer = stop_trickle.clone();
    let (first_sent_tx, first_sent_rx) = std::sync::mpsc::channel();
    let trickler = std::thread::spawn(move || {
        let mut last = std::time::Instant::now();
        let mut max_gap = std::time::Duration::ZERO;
        let mut sent = 0usize;
        for _ in 0..200 {
            if stop_trickle_peer.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            if sent > 0 {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            if s1.write_all(&[b'{']).is_err() {
                break;
            }
            let now = std::time::Instant::now();
            max_gap = max_gap.max(now.saturating_duration_since(last));
            last = now;
            sent += 1;
            if sent == 1 {
                let _ = first_sent_tx.send(());
            }
        }
        (sent, max_gap, last)
    });
    first_sent_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("trickler failed to write first body byte");
    let (joined_tx, joined_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = joined_tx.send(serving1.join().unwrap());
    });
    let (ended1, server_started_at, finished_at) = joined_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("the memory backend didn't end");
    let server_elapsed = finished_at.saturating_duration_since(server_started_at);
    stop_trickle.store(true, std::sync::atomic::Ordering::Release);
    let (sent, max_gap, last_write) = trickler.join().unwrap();
    let final_gap = finished_at.saturating_duration_since(last_write);
    assert!(
        ended1.as_ref().is_err_and(|e| e.contains("timed out")),
        "trickled partial handshake must time out at limits.connect, got {ended1:?} in {server_elapsed:?}"
    );
    assert!(
        (3..200).contains(&sent)
            && max_gap < connect_limit
            && final_gap < connect_limit
            && server_elapsed >= connect_limit.saturating_sub(std::time::Duration::from_millis(10))
            && server_elapsed < connect_limit * 2,
        "expected timeout near configured absolute deadline ({connect_limit:?}) during active \
         sub-deadline trickle (3 <= sent < 200, max_gap < {connect_limit:?}, final_gap < \
         {connect_limit:?}, server_elapsed < {:?}), got sent={sent}, max_gap={max_gap:?}, \
         final_gap={final_gap:?}, server_elapsed={server_elapsed:?}",
        connect_limit * 2
    );

    // Case 2: Valid handshake frame split by a 250 ms gap inside a 2 s `limits.connect` must succeed.
    struct ReservedMap(std::ptr::NonNull<u8>, usize);
    impl Drop for ReservedMap {
        fn drop(&mut self) {
            // SAFETY: `self.0` was mapped with length `self.1` by `reserve` and is unmapped once.
            unsafe {
                libc::munmap(self.0.as_ptr().cast(), self.1);
            }
        }
    }
    let path2 = versions.dir.path().join("split");
    MemoryCell::open_forked(&versions.socket, &path2, versions.version, versions.size)
        .unwrap()
        .close()
        .unwrap();
    let embedded2 = daemon
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(&daemon, &path2, arena))
        .unwrap();
    let sock2 = versions.dir.path().join("split.sock");
    let serving2 = super::serve(
        super::Listening { listener: UnixListener::bind(&sock2).unwrap(), socket: sock2.clone() },
        tenant,
        embedded2,
        super::Limits { connect: std::time::Duration::from_secs(2), ..super::Limits::default() },
    );
    let mut s2 = UnixStream::connect(&sock2).unwrap();
    let mem = ReservedMap(reserve(16 * ps), (16 * ps) as usize);
    let handshake = FromVmm::Handshake {
        regions: vec![GuestRegion {
            base_host_virt_addr: mem.0.as_ptr() as u64,
            size: (16 * ps) as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        }],
    };
    let body = serde_json::to_vec(&handshake).unwrap();
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    let split = frame.len() / 2;
    s2.write_all(&frame[..split]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(250));
    s2.write_all(&frame[split..]).unwrap();
    // Eager handshake should proceed to send `ToVmm::Map` without timing out at 200 ms.
    let (msg, _) = protocol::recv::<ToVmm>(&s2).unwrap();
    assert!(
        matches!(msg, ToVmm::Map { .. }),
        "expected eager Map after split handshake, got {msg:?}"
    );
    let _ = s2.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving2, std::time::Duration::from_secs(5));
}

/// Reproducer: `Vm::page_in_pieces` (`Filling::Eager`, board 15017) pages in pinned extent parts
/// and sends the arena memfd to the VM process without ever calling `PartSlab::list()`. When a
/// whole-slab (`SLAB`-sized) part is subsequently evicted or revoked, `Held::drop` sees
/// `listed == false` and returns the slab to `ArenaState::spares` unpunched instead of punching
/// it out of the arena memfd. Reusing that unpunched spare slab for a new extent writes new
/// plaintext directly into a stale `MAP_PRIVATE` mapping retained by the eager VM.
#[test]
fn eager_vm_slabs_must_be_punched_when_freed_so_reuse_cannot_leak_into_stale_mappings() {
    use cladefs_core::slabs::SLAB;
    let ps = page_size();
    // Use a 2 MiB image so part 0 is a full `SLAB`-sized (1 MiB) part eligible for arena spares.
    let size = 2 * SLAB;
    let image = vec![0x11u8; size as usize];
    let versions = Versions::of(&image, 0..0);
    let (a, a_serving) = versions.restore_eager("eager-unlisted");
    let _persisted = a.serve_maps();
    // Fault the VM's MAP_PRIVATE mapping onto the arena memfd's slab pages.
    assert_eq!(a.read(0, ps), vec![0x11u8; ps as usize]);

    let tenant = default_tenant().unwrap();
    let arena = tenant.memory_arena().id();

    // Shut down the backend socket so the backend exits, drops `Placed`, and unpins the parts,
    // while keeping `a`'s MAP_PRIVATE mapping alive (modeling a VM process retaining its mapping).
    a.stream.shutdown(std::net::Shutdown::Both).unwrap();
    let _ = joined_within(a_serving, std::time::Duration::from_secs(10));

    // Evict all cached extents in the arena; every slab listed to the eager VM MUST be punched
    // (never kept as an unpunched spare).
    let evicted = cladefs_core::cache::evict_least_used(Some(arena), |_| false);
    assert!(evicted >= SLAB, "expected at least one full slab evicted, got {evicted}");
    let after_evict_bytes = cladefs_core::slabs::arena_bytes(arena);
    // Punching the listed slab zaps the stale `0x11` PTEs out of `a`'s page tables immediately
    // (without `PartSlab::list()`, the slab stayed in `ArenaState::spares` and `a` kept reading
    // `0x11` directly from the unpunched spare).
    let after_evict_observed = a.read(0, ps);

    assert_eq!(
        after_evict_bytes, 0,
        "eager-mapped whole slab was kept as an unpunched spare ({after_evict_bytes} bytes left \
         in arena) because page_in_pieces never called PartSlab::list()"
    );
    assert_eq!(
        after_evict_observed,
        vec![0u8; ps as usize],
        "stale eager VM mapping still observed old bytes instead of zeros after listed slab punch"
    );
}

/// Reproducer (board 15260): `CachedExtent::revoke()` (invoked by `bucket::forget` on cell shred or
/// tenant key revocation) drops `parts.homes` and evicts every `PartSlot::Present(slab)` even when
/// `parts.placements[part] > 0 && parts.pins[part] > 0`, returning the freed sub-slab offset to the
/// arena free list without unmapping or fencing live `Filling::Eager` VMs (which have no
/// userfaultfd and never register with `stage_to`). Even for sub-slab (`4 * ps`) parts where
/// `ArenaState::spares` is unused and `MADV_REMOVE` punches the pages, a subsequent allocation in
/// the same arena reuses the exact same offset and leaks another cell's plaintext (`0xDD`)
/// directly into the still-running eager VM's `MAP_PRIVATE` guest RAM.
#[test]
fn live_eager_vm_must_not_read_reused_subslab_after_cache_revoke() {
    use cladefs_core::slabs::Wait;
    let ps = page_size();
    // Sub-slab (4 pages = 16 KiB, << 1 MiB SLAB) so ArenaState::spares (board 15086) is never
    // used and the freed sub-slab is punched via FALLOC_FL_PUNCH_HOLE before returning to the
    // arena free list.
    let pages = 4u64;
    let size = pages * ps;
    let image = vec![0x11u8; size as usize];
    let versions = Versions::of(&image, 0..0);
    let (a, a_serving) = versions.restore_eager("eager-revoke-live");
    let _persisted = a.serve_maps();
    // Fault VM A's MAP_PRIVATE mapping onto the arena memfd's sub-slab pages.
    assert_eq!(a.read(0, ps), vec![0x11u8; ps as usize]);

    let tenant = default_tenant().unwrap();
    let arena = tenant.memory_arena().id();

    // Keep VM A and its backend connection LIVE while triggering key revocation / shred.
    let forgotten = cladefs_core::bucket::forget(
        bucket_cell::keys::Scope::Tenant(versions.version.tenant),
        "revoke live eager vm",
    );
    assert!(
        forgotten.extents >= 1 && forgotten.bytes >= size,
        "expected bucket::forget to revoke the live eager VM's cached extent, got {forgotten:?}"
    );

    // Another allocation in the same arena receives the freed sub-slab offset and writes 0xDD.
    let reused = cladefs_core::slabs::alloc(arena, pages, Wait::No).unwrap();
    reused.write(0, &vec![0xDDu8; size as usize]).unwrap();

    // The still-running eager VM reads guest RAM at offset 0: Linux minor-faults from arena_fd at
    // the reused offset and silently delivers 0xDD into guest RAM.
    let observed = a.read(0, ps);
    drop(reused);

    a.stream.shutdown(std::net::Shutdown::Both).unwrap();
    let _ = joined_within(a_serving, std::time::Duration::from_secs(10));

    assert_ne!(
        observed[0], 0xDD,
        "live eager VM silently read another cell's plaintext 0xDD after bucket::forget / \
         CachedExtent::revoke() freed pinned sub-slab while the VM still mapped it"
    );
}

/// Board 15421: an out-of-process `Filling::Eager` VM that disconnects its memory backend socket
/// while retaining its `MAP_PRIVATE` mapping of the shared arena memfd must NOT have its pinned
/// slab offsets released for reuse until the VM process actually exits. Once the VM exits, the
/// fenced pinned slabs are released and reclaimed.
#[test]
fn disconnected_eager_vm_retaining_mapping_cannot_observe_reused_arena_plaintext() {
    use cladefs_core::slabs::Wait;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let ps = page_size();
    let pages = 4u64;
    let size = pages * ps;
    let image = vec![0x11u8; size as usize];
    let versions = Versions::of(&image, 0..0);
    let limits = super::Limits { persist: PERSIST_DEADLINE, ..super::Limits::default() };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "eager-disconnect-fence", limits, size);

    let ctl_path = versions.dir.path().join("ctl.sock");
    let ctl_listener = UnixListener::bind(&ctl_path).unwrap();
    let role = format!("eager-disconnect:{size}:{}:{}", ctl_path.display(), backend.display());
    let mut child = child_vmm_as(&role);

    let (mut ctl, _) = ctl_listener.accept().unwrap();
    ctl.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    let mut ready = [0u8; 9];
    ctl.read_exact(&mut ready).unwrap();
    assert_eq!(ready[0], b'D');
    let mapped_offset = u64::from_le_bytes(ready[1..9].try_into().unwrap());

    // Backend thread finishes promptly after the child closes its backend socket, while the
    // exit-fencing task retains the child's pinned `Placed` guards until process exit.
    let _ = joined_within(serving, std::time::Duration::from_secs(10));

    let tenant = default_tenant().unwrap();
    let arena = tenant.memory_arena().id();

    // Evict while the disconnected child is still alive: its pinned slab MUST NOT be evicted or
    // unpinned until the child exits.
    let _ = cladefs_core::cache::evict_least_used(Some(arena), |_| false);
    assert!(
        cladefs_core::slabs::arena_bytes(arena) >= size,
        "pinned slab must stay resident and un-evicted while disconnected eager VM is still alive"
    );

    // Revoke the cached extent (`bucket::forget` punches pages while keeping the pinned `Home`
    // offset reserved), then allocate new memory in the same arena and fill it with `0xDD`.
    // Because the disconnected child is still alive, its pinned sub-slab offset MUST remain
    // reserved and MUST NOT be reused for `0xDD`.
    let _ = cladefs_core::bucket::forget(
        bucket_cell::keys::Scope::Tenant(versions.version.tenant),
        "revoke disconnected eager vm",
    );
    let reused = cladefs_core::slabs::alloc(arena, pages, Wait::No).unwrap();
    assert_ne!(
        reused.location().offset,
        mapped_offset,
        "pinned arena offset {mapped_offset:#x} was reused while disconnected eager VM was still alive"
    );
    reused.write(0, &vec![0xDDu8; size as usize]).unwrap();

    // Ask the still-alive disconnected child to read both a previously faulted page (0) and a
    // previously unfaulted page (`ps`) from its retained `MAP_PRIVATE` arena mapping.
    ctl.write_all(b"C").unwrap();
    let mut observed = [0u8; 32];
    ctl.read_exact(&mut observed).unwrap();
    drop(reused);

    assert!(
        observed.iter().all(|&b| b != 0xDD),
        "disconnected eager VM observed reused arena plaintext 0xDD while still alive: {observed:02x?}"
    );

    // Let the child exit cleanly and confirm the exit-fencing task releases the specific pinned
    // offset reservation so it can be allocated again (hotbed review 428 #2680).
    let _ = ctl.write_all(b"X");
    drop(ctl);
    let status = exited_within(&mut child, std::time::Duration::from_secs(5));
    assert!(status.success(), "child VM process exited abnormally: {status}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut probe = Vec::new();
        let mut reclaimed = false;
        for _ in 0..64 {
            let Ok(slab) = cladefs_core::slabs::alloc(arena, pages, Wait::No) else {
                break;
            };
            if slab.location().offset == mapped_offset {
                reclaimed = true;
                break;
            }
            probe.push(slab);
        }
        drop(probe);
        if reclaimed {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "fenced eager arena offset {mapped_offset:#x} was not released for reuse after child VM exited"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn window_prefault_flood_must_not_starve_persist() {
    use std::os::fd::AsFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let ps = page_size();
    const PAGES: u64 = 16;
    let disk_size = PAGES * ps;
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);
    let disk_path = versions.dir.path().join("prefault-disk");
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        let image = pattern(0x42, disk_size as usize);
        blocks.write(0, &image).unwrap();
        blocks.flush().unwrap();
    });
    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let cell = disk_embedded.open_cell().clone();

    let windows = [("extents", disk_size)];
    let (vmm, serving) = versions.restore_with(versions.version, "prefault-vm", &windows);
    let persisted = vmm.serve_maps();
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("extents", cell.clone())), Ok(disk_size));

    // Continuously enqueue fire-and-forget `Window::prefault` hints (modeling a guest sending
    // `PREFAULT` messages over its extent stream). Because `Window::prefault` is queued in a
    // bounded low-priority queue drained only when no higher-priority work is pending, `Persist`
    // must not be starved (board 15132).
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flood = stop.clone();
    let flood_window = window.clone();
    let flood_cell = cell.clone();
    let flooder = std::thread::spawn(move || {
        while !stop_flood.load(Ordering::Acquire) {
            flood_window.prefault("extents", flood_cell.clone(), 0, disk_size);
        }
    });

    std::thread::sleep(std::time::Duration::from_millis(20));
    protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[]).unwrap();
    let got = persisted.recv_timeout(std::time::Duration::from_millis(500));

    stop.store(true, Ordering::Release);
    flooder.join().unwrap();
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    assert!(
        got.is_ok(),
        "Persist was starved past 500ms while Window::prefault flooded the memory backend"
    );
}

/// Review 349 #2067 / Review 350 #2068 / board 15538: while a `Persist` is in flight and both a
/// second `Persist` (delivered ahead of `Mapped` so `self.persist_due` is populated before
/// `Persist #1` returns) and a synchronous F_DISK commit (`window.commit_dirty_sync`) are already
/// queued, `Vm::run` must service the disk commit before starting `Persist #2`.
#[test]
fn persist_flood_must_not_starve_disk_commit() {
    use std::future::Future;
    use std::os::fd::AsFd;

    let ps = page_size();
    const PAGES: u64 = 16;
    const RAM_SIZE: u64 = 12 << 20;
    const SECOND_NODE_OFFSET: u64 = 6 << 20;
    let disk_size = PAGES * ps;
    let versions = Versions::of(&vec![0x01u8; RAM_SIZE as usize], 0..0);
    let disk_path = versions.dir.path().join("persist-flood-disk");
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        let image = pattern(0x51, disk_size as usize);
        blocks.write(0, &image).unwrap();
        blocks.flush().unwrap();
    });
    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let cell = disk_embedded.open_cell().clone();

    // Drive `vmm.stream` directly so we can pause `Persist #1` at its `ToVmm::Map` reply and
    // deterministically queue both `Persist #2` and `commit_dirty_sync` before `Persist #1` exits.
    let windows = [("extents", disk_size)];
    let (vmm, serving) = versions.restore_with(versions.version, "persist-flood-vm", &windows);
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");

    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut disk_fut = Box::pin(window.disk("extents", cell.clone()));
    assert!(disk_fut.as_mut().poll(&mut cx).is_pending());
    let (msg, fds) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Map { id, region, entries } = msg else {
        panic!("expected disk attach Map, got {msg:?}");
    };
    vmm.apply(id, region, &entries, &fds);
    assert_eq!(runtime.block_on(disk_fut), Ok(disk_size));

    let dirty_page_at = |offset: u64, byte: u8| {
        // SAFETY: `offset + ps <= RAM_SIZE`, staying within `FakeVmm`'s own guest RAM reservation.
        let ptr = unsafe { vmm.base.as_ptr().add(offset as usize) };
        // SAFETY: Replaces one page inside `FakeVmm`'s own reservation with a private anonymous
        // page so `keep_private_pages` observes a dirty page without triggering a UFFD fault.
        let mapped = unsafe {
            libc::mmap(
                ptr as *mut libc::c_void,
                ps as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_FIXED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mapped, libc::MAP_FAILED);
        // SAFETY: The page was just mapped readable/writable for `ps` bytes.
        unsafe { std::ptr::write(ptr, byte) };
    };

    // Start Persist #1 (dirtying node 0) and pause it at its `ToVmm::Map` reply.
    dirty_page_at(0, 0x11);
    protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[]).unwrap();
    let (msg, fds1) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Map { id: id1, region: reg1, entries: entries1 } = msg else {
        panic!("expected Persist #1 Map on region 0, got {msg:?}");
    };
    assert_eq!(reg1, 0);
    // Apply Persist #1's node-0 mapping before replying `Mapped` so Persist #1's post-`Mapped`
    // `install` succeeds cleanly, while leaving `SECOND_NODE_OFFSET` in a distinct node.
    vmm.apply_entries(reg1, &entries1, &fds1);

    // While Persist #1 is blocked waiting for `Mapped { id: id1 }`:
    // 1. Dirty a distinct tree node (`SECOND_NODE_OFFSET`) so Persist #2 will also block on its
    //    own `ToVmm::Map` reply without disturbing Persist #1's node-0 installation.
    // 2. Send Persist #2 ahead of `Mapped { id: id1 }` on the same stream so `wait_for_mapped`
    //    deterministically stashes Persist #2 in `self.persist_due` before Persist #1 returns.
    // 3. Poll `commit_dirty_sync` once so its `window::Request` is already in `self.windows`.
    dirty_page_at(SECOND_NODE_OFFSET, 0x22);
    protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[]).unwrap();
    let mut commit_fut = Box::pin(window.commit_dirty_sync("extents", cell.clone(), vec![0..ps]));
    assert!(commit_fut.as_mut().poll(&mut cx).is_pending());

    // Release Persist #1 and observe its `Persisted` reply, WITHOUT answering Persist #2's map.
    protocol::send(&vmm.stream, &FromVmm::Mapped { id: id1 }, &[]).unwrap();
    let (msg, _) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Persisted { result: res1, .. } = msg else {
        panic!("expected Persist #1 Persisted, got {msg:?}");
    };
    assert!(res1.get("error").is_none(), "Persist #1 failed: {res1}");

    // If `Vm::run` serviced Persist #2 before `serve_window`, Persist #2 would block waiting for
    // its unanswered `ToVmm::Map` reply and `commit_fut` could never complete.
    let committed = runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(2), commit_fut).await
    });
    assert_eq!(
        committed,
        Ok(Ok(())),
        "synchronous F_DISK commit did not run before queued Persist #2"
    );

    // Now finish Persist #2 cleanly.
    let (msg, fds2) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Map { id: id2, region: reg2, entries: entries2 } = msg else {
        panic!("expected Persist #2 Map, got {msg:?}");
    };
    vmm.apply(id2, reg2, &entries2, &fds2);
    let (msg, _) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    let ToVmm::Persisted { result: res2, .. } = msg else {
        panic!("expected Persist #2 Persisted, got {msg:?}");
    };
    assert!(res2.get("error").is_none(), "Persist #2 failed: {res2}");

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));
}

#[test]
fn persist_fault_must_not_corrupt_live_vm_ram_with_zeros() {
    let ps = page_size();
    // 12 MiB spans many block-device tree nodes on 4 KiB, 16 KiB, and 64 KiB hosts:
    // offset 0 is dirtied during setup, and `LAZY_BASE` (6 MiB) is a distinct untouched
    // `Entry::Lazy` node synchronized against `keep_private_pages` via test hook rendezvous
    // (board 15170, review 281 #1611/#1616/#1617, review 283 #1638).
    const RAM_SIZE: u64 = 12 << 20;
    const LAZY_BASE: u64 = 6 << 20;
    let image: Vec<u8> = (0..RAM_SIZE / ps)
        .flat_map(|page| {
            // Every byte non-zero so zero-page corruption is unambiguous.
            let fill = ((page % 250) as u8) + 1;
            vec![fill; ps as usize]
        })
        .collect();
    let versions = Versions::of(&image, 0..0);
    let (vmm, serving) = versions.restore("persist-fault");
    // Serve maps concurrently so multi-node setup stores never block on any host page size
    // (review 281 finding 1617).
    let persisted = vmm.serve_maps();

    // Dirty one page in node 0 so persist has private work to scan while `LAZY_BASE` stays lazy.
    vmm.store(0, &vec![0xA5u8; ps as usize]);

    // Rendezvous with `keep_private_pages` so the UFFD fault on `LAZY_BASE` is guaranteed to be
    // handled inside `keep_private_pages_serving_faults` -> `resolve_persist_fault` (review 283
    // finding 1638).
    let (scan_entered_tx, scan_entered_rx) = std::sync::mpsc::channel();
    let (fault_done_tx, fault_done_rx) = std::sync::mpsc::channel();
    let _hook =
        super::handler::test_hooks::on_persist_scan_started(vmm.addr(0) as u64, move || {
            let _ = scan_entered_tx.send(());
            let _ = fault_done_rx.recv_timeout(std::time::Duration::from_secs(10));
        });

    let target = LAZY_BASE;
    protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[]).unwrap();
    scan_entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("keep_private_pages did not start within 5s");
    let observed_by_t2 = vmm.read(target, target + ps);
    let _ = fault_done_tx.send(());
    let result = persisted.recv().unwrap();

    let expected = &image[target as usize..(target + ps) as usize];
    assert_eq!(
        observed_by_t2,
        expected,
        "UFFD fault during persist silently corrupted live VM RAM with zeros (first 8 bytes: \
         {:?}, expected: {:?})",
        &observed_by_t2[..8],
        &expected[..8]
    );
    let err = result
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("expected persist-fault error, got {result}"));
    assert!(
        err.contains("a page discarded since its scan"),
        "expected persist-fault error, got {result}"
    );

    let observed_after = vmm.read(target, target + ps);
    assert_eq!(
        observed_after, expected,
        "live VM RAM remained corrupted with zeros after failed persist returned"
    );

    // Verify the materialized lazy node is tracked coherently (review 281 finding 1611): writing
    // to `target` and then faulting/discarding a sibling page `target + ps` in the same node must
    // NOT remap the whole node over our guest write.
    let guest_write = vec![0xCCu8; ps as usize];
    vmm.store(target, &guest_write);
    assert_eq!(
        // SAFETY: Discards sibling page `target + ps` inside the same materialized node so reading it
        // triggers a fresh UFFD fault handled by `Vm::fault`.
        unsafe {
            libc::madvise(
                vmm.addr(target + ps) as *mut libc::c_void,
                ps as usize,
                libc::MADV_DONTNEED,
            )
        },
        0
    );
    let sibling = vmm.read(target + ps, target + 2 * ps);
    assert_eq!(
        sibling,
        &image[(target + ps) as usize..(target + 2 * ps) as usize],
        "discarded sibling page in persist-materialized node must restore real image bytes"
    );
    assert_eq!(
        vmm.read(target, target + ps),
        guest_write,
        "sibling fault overwrote guest write in persist-materialized lazy node"
    );

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));
}

#[test]
fn unanswered_map_with_persist_frames_must_not_wedge_drain() {
    let ps = page_size();
    let versions = Versions::of(&pattern(3, (16 * ps) as usize), 0..0);
    let (vmm, serving) = versions.restore("answered-wedge");
    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon().clone();

    // Trigger a fault on page 0 so the backend sends `ToVmm::Map` and enters `Vm::answered(id)`.
    let vmm_fault = vmm.clone();
    let fault_thread = std::thread::spawn(move || {
        let _ = vmm_fault.read(0, ps);
    });
    let (msg, _fds) = protocol::recv::<ToVmm>(&vmm.stream).unwrap();
    assert!(matches!(msg, ToVmm::Map { .. }), "expected Map, got {msg:?}");

    // Send a single valid `Persist` while the `Map` remains unanswered (not a second duplicate
    // `Persist` that would end the backend on a protocol error; review 281 finding 1618), then
    // verify `drain_daemon` completes promptly and `serving` exits specifically due to drain.
    protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));

    let drained = daemon
        .runtime()
        .handle()
        .block_on(crate::drain::drain_daemon(&daemon, std::time::Duration::from_secs(2)));
    let ended = joined_within(serving, std::time::Duration::from_secs(10));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    drop(fault_thread);

    assert_eq!(
        drained.map_err(|left| format!("{left:?}")),
        Ok(()),
        "drain_daemon wedged because Vm::answered ignores drain::draining"
    );
    assert_eq!(
        ended,
        Err("the daemon drains".to_owned()),
        "Vm::answered must exit specifically due to drain, not a protocol error or socket close"
    );
}

/// board 15227: `Vm::discard_disk` stages an uncommitted `disk.blocks.discard(at, len)`, while a
/// read-only page fault on a fragmented `F_DISK` node must never call `rewrite()` / `blocks.flush()`
/// on `disk.blocks`, ensuring uncommitted discards (or partial/failed commits) are never silently
/// committed.
/// Creates a `Kind::Disk` cell at `path` with `capacity` bytes (board 15393).
fn create_disk_cell(runtime: &tokio::runtime::Handle, path: &std::path::Path, capacity: u64) {
    drop(
        runtime
            .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
                path,
                capacity,
                cladefs_core::host_cell::CellOf::New(cladefs_core::host_cell::DEFAULT_TENANT),
                bucket_cell::cell::Kind::Disk,
            ))
            .unwrap(),
    );
}

/// Creates a `Kind::Disk` cell at `path`, resizes its `BlockDevice` to `disk_size`, runs `seed`,
/// flushes, and closes it so subsequent `embed_at` + `window.disk` attaches see the seeded image.
fn seed_disk_cell<R>(
    path: &std::path::Path,
    disk_size: u64,
    seed: impl FnOnce(&block_device::BlockDevice) -> R,
) -> R {
    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    create_disk_cell(&runtime, path, cladefs_core::memory::memory_capacity(disk_size));
    let embed = crate::embedded::embed_at(tenant.daemon(), path, tenant.memory_arena().clone());
    let embedded = runtime.block_on(embed).unwrap();
    let dev = storage_device::DeviceHolder::new(embedded.device().unwrap());
    let blocks = block_device::BlockDevice::open(dev, Default::default()).unwrap();
    blocks.resize(disk_size).unwrap();
    let out = seed(&blocks);
    blocks.flush().unwrap();
    drop(blocks);
    drop(embedded);
    out
}

#[test]
fn disk_read_fault_rewrite_must_not_commit_uncommitted_discard() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);

    // Build a 2-node F_DISK cell: page 0 (in node 0) holds non-zero data `0xAB`, while node 1 is
    // fragmented with alternating non-zero pages and discarded holes so mapping node 1 exceeds
    // `budget.windows = 16` and triggers `Vm::map_node` -> `rewrite()`.
    let disk_path = versions.dir.path().join("f-disk-cell");
    // 2 MiB safely spans >= 2 block-device tree nodes on both 4 KiB (~680 KiB/node) and 16 KiB
    // (~704 KiB/node) hosts.
    let disk_size: u64 = 2 << 20;
    let page0_data = vec![0xABu8; ps as usize];
    let node1_at: u64 = seed_disk_cell(&disk_path, disk_size, |blocks| {
        let full: Vec<u8> =
            (0..disk_size / ps).flat_map(|p| vec![((p % 250) as u8) + 1; ps as usize]).collect();
        blocks.write(0, &full).unwrap();
        blocks.write(0, &page0_data).unwrap();
        blocks.flush().unwrap();
        let nb = blocks.node_bytes().next_multiple_of(ps);
        assert!(nb * 2 <= disk_size, "disk_size {disk_size} must hold >= 2 nodes of {nb}");
        // Fragment node 1 with alternating 1-page holes so it has > 16 runs.
        for page in (0..40u64).step_by(2) {
            blocks.discard(nb + page * ps, ps).unwrap();
        }
        nb
    });

    let tenant = default_tenant().unwrap();
    let embed =
        crate::embedded::embed_at(tenant.daemon(), &disk_path, tenant.memory_arena().clone());
    let disk_embedded = tenant.daemon().runtime().handle().block_on(embed).unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let budget = super::Budget { memory: 1024, windows: 16 };
    let limits =
        super::Limits { persist: PERSIST_DEADLINE, mappings: budget, ..super::Limits::default() };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "disk-rewrite-vm", limits, versions.size);
    let windows = [("disk", disk_size)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let runtime = tenant.daemon().runtime().handle().clone();
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");

    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(disk_size));

    // Issue an UNCOMMITTED discard of page 0 (`window.commit` is never called).
    assert_eq!(runtime.block_on(window.discard("disk", disk_cell.clone(), 0, ps)), Ok(()));
    // Also discard page 1 of fragmented node 1 (unmaterialized) to verify both over-budget
    // materialization and lazy discard overlay return zeros without committing (review 265 #1462).
    assert_eq!(
        runtime.block_on(window.discard("disk", disk_cell.clone(), node1_at + ps, ps)),
        Ok(())
    );

    // Perform a READ-ONLY access on fragmented node 1 (exceeds `budget.windows = 16`): must
    // materialize directly into the existing `Entry::Lazy` VMA without flushing `disk.blocks` or
    // exceeding `budget.windows` mappings (board 15227, review 265 #1463).
    let node1_page0 = vmm.read_window(0, node1_at, node1_at + ps);
    assert_eq!(node1_page0, vec![0u8; ps as usize], "discarded page 0 of node 1 must read zeros");
    let node1_page1 = vmm.read_window(0, node1_at + ps, node1_at + 2 * ps);
    assert_eq!(
        node1_page1,
        vec![0u8; ps as usize],
        "uncommitted discard on lazy over-budget disk node must read as zeros"
    );
    let node1_page3 = vmm.read_window(0, node1_at + 3 * ps, node1_at + 4 * ps);
    assert_eq!(
        node1_page3,
        vec![(((node1_at / ps + 3) % 250) as u8) + 1; ps as usize],
        "non-discarded page on materialized over-budget disk node must return committed bytes"
    );
    let disk_vmas = mappings_in(vmm.window_addr(0, 0), disk_size);
    assert!(
        disk_vmas <= budget.windows,
        "fragmented over-budget disk node created {disk_vmas} VMAs (past budget {})",
        budget.windows
    );

    // Also read page 0 of lazy under-budget node 0: must observe the uncommitted discard as zeros
    // without committing it (review 265 #1462).
    let guest_page0 = vmm.read_window(0, 0, ps);
    assert_eq!(
        guest_page0,
        vec![0u8; ps as usize],
        "uncommitted discard on lazy under-budget disk node must read as zeros"
    );

    // Shut down the VM without ever calling `window.commit(...)` (simulating crash/reboot).
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    // Reopen a fresh `BlockDevice` view over the disk cell and inspect committed page 0:
    // because `window.commit` was never called, page 0 must still hold `0xAB`, NOT zeros.
    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    let mut committed_page0 = vec![0u8; ps as usize];
    assert_eq!(fresh_blocks.read(0, &mut committed_page0).unwrap(), ps as usize);
    assert_eq!(
        committed_page0,
        page0_data,
        "read-only page fault triggering Vm::map_node -> rewrite() -> blocks.flush() silently \
         committed an uncommitted discard_disk on page 0 (first 8 bytes: {:?}, expected: {:?})",
        &committed_page0[..8],
        &page0_data[..8]
    );
}

/// board 15220: a multi-window (`> DIFF_WINDOW`) diff overlay that fails while reading or staging
/// a later window must not leave earlier windows committed to the memory cell.
#[test]
fn failed_multi_window_diff_overlay_leaves_base_cell_untouched() {
    use std::os::unix::fs::FileExt as _;

    let ps = page_size();
    let window = super::handler::DIFF_WINDOW;
    let size = window + 2 * ps;

    // Build a base cell spanning two `DIFF_WINDOW`s with distinct bytes at offset 0 and `window`.
    let versions = Versions::of(&pattern(1, (4 * ps) as usize), 0..0);
    let base_path = versions.dir.path().join("multi-win-base");
    let page0_base = pattern(0x11, ps as usize);
    let win1_base = pattern(0x22, ps as usize);
    {
        let cell = MemoryCell::open(&versions.socket, &base_path, size).unwrap();
        cell.write(0, &page0_base).unwrap();
        cell.write(window, &win1_base).unwrap();
        cell.commit().unwrap();
        cell.close().unwrap();
    }

    // Create a sparse diff spanning both windows, then truncate it inside window 1 AFTER
    // `open_diff_files` succeeds so window 0 stages cleanly and window 1 fails with UnexpectedEof.
    let dir = tempfile::tempdir().unwrap();
    let diff_path = dir.path().join("multi-win.diff");
    {
        let f = File::create(&diff_path).unwrap();
        f.set_len(size).unwrap();
        f.write_all_at(&pattern(0xAA, ps as usize), 0).unwrap();
        f.write_all_at(&pattern(0xBB, ps as usize), window).unwrap();
    }

    let tenant = default_tenant().unwrap();
    let embedded = tenant
        .daemon()
        .runtime()
        .handle()
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &base_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let diffs = super::open_diff_files(&embedded, &[diff_path.clone()]).unwrap();
    assert!(diffs.is_some());

    // Truncate mid-page in window 1 so `sparse_data_ranges_in` sees `[window, window + 1)` which
    // rounds up to `window + ps`, causing `read_exact_at` to fail after window 0 was staged.
    std::fs::OpenOptions::new().write(true).open(&diff_path).unwrap().set_len(window + 1).unwrap();

    let sock_path = dir.path().join("serve.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let serving = super::serve_with_diffs(
        super::Listening { listener, socket: sock_path.clone() },
        tenant.clone(),
        embedded.clone(),
        super::Limits::default(),
        diffs,
    );
    let stream = UnixStream::connect(&sock_path).unwrap();
    let handshake = FromVmm::Handshake {
        regions: vec![GuestRegion {
            base_host_virt_addr: ps,
            size: size as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        }],
    };
    protocol::send(&stream, &handshake, &[]).unwrap();
    drop(stream);
    let outcome = serving.join().unwrap();
    assert!(outcome.is_err(), "truncated window 1 diff overlay must fail, got {outcome:?}");

    // Reopen a fresh BlockDevice view over the cell: page 0 MUST still hold `page0_base` (0x11),
    // NOT 0xAA from the staged window 0.
    let fresh = super::handler::open_blocks(&embedded).unwrap();
    let mut got0 = vec![0u8; ps as usize];
    assert_eq!(fresh.read(0, &mut got0).unwrap(), ps as usize);
    assert_eq!(
        got0,
        page0_base,
        "failed multi-window diff overlay left window 0 committed (first 8 bytes: {:?})",
        &got0[..8]
    );
    let mut got1 = vec![0u8; ps as usize];
    assert_eq!(fresh.read(window, &mut got1).unwrap(), ps as usize);
    assert_eq!(got1, win1_base);

    // Also verify page/window-aligned truncation after `open_diff_files` (review 265 finding 1466):
    // truncating right at `window` must be rejected rather than accepted as trailing holes.
    let diff_aligned = dir.path().join("multi-win-aligned.diff");
    {
        let f = File::create(&diff_aligned).unwrap();
        f.set_len(size).unwrap();
        f.write_all_at(&pattern(0xCC, ps as usize), 0).unwrap();
        f.write_all_at(&pattern(0xDD, ps as usize), window).unwrap();
    }
    let diffs_aligned = super::open_diff_files(&embedded, &[diff_aligned.clone()]).unwrap();
    std::fs::OpenOptions::new().write(true).open(&diff_aligned).unwrap().set_len(window).unwrap();
    let sock_aligned = dir.path().join("serve-aligned.sock");
    let listener_aligned = UnixListener::bind(&sock_aligned).unwrap();
    let serving_aligned = super::serve_with_diffs(
        super::Listening { listener: listener_aligned, socket: sock_aligned.clone() },
        tenant,
        embedded.clone(),
        super::Limits::default(),
        diffs_aligned,
    );
    let stream_aligned = UnixStream::connect(&sock_aligned).unwrap();
    protocol::send(&stream_aligned, &handshake, &[]).unwrap();
    drop(stream_aligned);
    let outcome_aligned = serving_aligned.join().unwrap();
    assert!(
        outcome_aligned.is_err(),
        "page/window-aligned diff truncation must fail, got {outcome_aligned:?}"
    );
    let fresh2 = super::handler::open_blocks(&embedded).unwrap();
    assert_eq!(fresh2.read(0, &mut got0).unwrap(), ps as usize);
    assert_eq!(got0, page0_base, "aligned-truncation failure left window 0 committed");
}

/// board 15219, review 265 findings 1458 & 1459: `sparse_fs_supported` rejects filesystems that
/// conservatively report holes as data (FUSE, OverlayFS, vfat, ramfs, hugetlbfs, NFS), ZFS (where
/// compression can convert explicit all-zero writes into holes), and filesystems whose allocation
/// unit exceeds host page size, while accepting verified exact-sparse filesystems with block size
/// <= host page size.
#[test]
fn sparse_fs_verification_rejects_conservative_and_oversized_mounts() {
    use super::handler::{
        BCACHEFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC, CLADEFS_MAGIC, EXT4_SUPER_MAGIC, F2FS_SUPER_MAGIC,
        FUSE_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC, TMPFS_MAGIC, XFS_SUPER_MAGIC, ZFS_SUPER_MAGIC,
        sparse_fs_supported,
    };

    const PS: u64 = 4096;
    // Verified sparse filesystems with allocation unit <= page size are accepted.
    for magic in [
        TMPFS_MAGIC,
        EXT4_SUPER_MAGIC,
        XFS_SUPER_MAGIC,
        BTRFS_SUPER_MAGIC,
        F2FS_SUPER_MAGIC,
        BCACHEFS_SUPER_MAGIC,
        CLADEFS_MAGIC,
    ] {
        assert!(sparse_fs_supported(magic, 4096, 4096, PS), "magic {magic:#x}");
    }
    // FUSE, OverlayFS, ZFS, vfat (0x4d44), ramfs (0x858458f6), hugetlbfs (0x958458f6), and NFS
    // (0x6969) are rejected.
    for magic in [
        FUSE_SUPER_MAGIC,
        OVERLAYFS_SUPER_MAGIC,
        ZFS_SUPER_MAGIC,
        0x4d44,
        0x8584_58f6,
        0x9584_58f6,
        0x6969,
    ] {
        assert!(
            !sparse_fs_supported(magic, 4096, 4096, PS),
            "unsupported magic {magic:#x} must be rejected"
        );
    }
    // Oversized allocation block sizes (e.g. ext4 64 KiB bigalloc) and zero sizes are rejected.
    assert!(!sparse_fs_supported(EXT4_SUPER_MAGIC, 64 << 10, 4096, PS));
    assert!(!sparse_fs_supported(EXT4_SUPER_MAGIC, 4096, 64 << 10, PS));
    assert!(!sparse_fs_supported(EXT4_SUPER_MAGIC, 0, 0, PS));
    // 16 KiB host pages accept 4 KiB and 16 KiB block sizes, reject 64 KiB.
    assert!(sparse_fs_supported(EXT4_SUPER_MAGIC, 4096, 4096, 16384));
    assert!(sparse_fs_supported(TMPFS_MAGIC, 16384, 16384, 16384));
    assert!(!sparse_fs_supported(EXT4_SUPER_MAGIC, 65536, 4096, 16384));
}

/// Online `F_DISK` resize: a fresh disk starts at `min(cell.capacity, window_len)`, refuses shrink
/// (`ENOTSUP`) and past-window / unaligned sizes (`EINVAL`), grows across a partial node boundary
/// without clobbering uncommitted dirty guest pages below `old_size`, exposes the grown tail as
/// zeros with working UFFD-WP dirty tracking, and persists the grown size and writes across reopen.
#[test]
fn disk_resize_grows_across_partial_node_without_clobbering_dirty_pages() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);
    let initial_size: u64 = 1 << 20; // 1 MiB: not a multiple of 4 KiB node_bytes (696,320)
    let grown_size: u64 = 3 << 20;
    let window_len: u64 = 4 << 20;

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_path = versions.dir.path().join("f-disk-resize");
    let cell_cap: u64 = initial_size;
    create_disk_cell(&runtime, &disk_path, cell_cap);
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let (backend, serving) =
        versions.serve_fork(versions.version, "disk-resize-vm", std::time::Duration::from_secs(30));
    let windows = [("disk", window_len)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    // Brand-new disk cell sizes to `min(cell.capacity, window_len)` = `initial_size`.
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(initial_size));

    // Discard past `initial_size` is rejected while disk is still `initial_size`.
    assert_eq!(
        runtime.block_on(window.discard("disk", disk_cell.clone(), initial_size, ps)),
        Err(Errno::EINVAL)
    );

    // Fault in and dirty the last page of the initial disk (inside the partial boundary node),
    // leaving it UNCOMMITTED across the resize.
    let before_end_off = initial_size - ps;
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(before_end_off as usize), 0x42, ps as usize);
    }

    // Invalid resize requests are refused without affecting the disk.
    assert_eq!(
        runtime.block_on(window.resize_disk("disk", disk_cell.clone(), initial_size - ps)),
        Err(Errno::ENOTSUP)
    );
    assert_eq!(
        runtime.block_on(window.resize_disk("disk", disk_cell.clone(), window_len + ps)),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        runtime.block_on(window.resize_disk("disk", disk_cell.clone(), initial_size + 512)),
        Err(Errno::EINVAL)
    );

    // Grow cell capacity and resize the disk online to `grown_size`.
    runtime.block_on(disk_cell.set_capacity(grown_size * 2)).unwrap();
    assert_eq!(runtime.block_on(window.resize_disk("disk", disk_cell.clone(), grown_size)), Ok(()));

    // The uncommitted dirty page below `initial_size` must survive untouched.
    assert_eq!(
        vmm.read_window(0, before_end_off, initial_size),
        vec![0x42u8; ps as usize],
        "resize clobbered uncommitted dirty page below old_size"
    );

    // The newly grown tail (both in the partial boundary node and in a fresh later node) reads as
    // zeros and tracks dirty writes via UFFD-WP.
    let partial_tail_off = initial_size;
    let fresh_node_off = grown_size - ps;
    assert_eq!(vmm.read_window(0, partial_tail_off, partial_tail_off + ps), vec![0u8; ps as usize]);
    assert_eq!(vmm.read_window(0, fresh_node_off, fresh_node_off + ps), vec![0u8; ps as usize]);

    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(partial_tail_off as usize), 0x77, ps as usize);
        std::ptr::write_bytes(base.add(fresh_node_off as usize), 0x99, ps as usize);
    }

    // Commit and shut down.
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    // Reopen a fresh `BlockDevice` and verify the durable size and all three pages.
    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    assert_eq!(fresh_blocks.size().unwrap(), grown_size);
    for (off, expected) in
        [(before_end_off, 0x42u8), (partial_tail_off, 0x77u8), (fresh_node_off, 0x99u8)]
    {
        let mut buf = vec![0u8; ps as usize];
        assert_eq!(fresh_blocks.read(off, &mut buf).unwrap(), ps as usize);
        assert_eq!(buf, vec![expected; ps as usize], "mismatch at offset {off:#x}");
    }
}

/// `Vm::discard_disk` splits a materialized `F_DISK` node's mapping with `Entry::Zeros` via
/// `drop(self.lay_out(index, &entries)); self.send_map(index, entries, &[])?;` without ever
/// checking `self.budget.windows`. Repeated alternating 1-page discards (`fstrim` / `blkdiscard` /
/// `mount -o discard` or a hostile guest) grow the VMM's VMA count without bound past
/// `budget.windows` (and on a real VM past `vm.max_map_count`, causing `MapRefused` -> backend
/// failure -> VM crash).
#[test]
fn disk_discard_must_respect_window_mapping_budget() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);

    let disk_path = versions.dir.path().join("f-disk-discard-budget");
    let disk_size: u64 = 2 << 20;
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        let full: Vec<u8> =
            (0..disk_size / ps).flat_map(|p| vec![((p % 250) as u8) + 1; ps as usize]).collect();
        blocks.write(0, &full).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let embed =
        crate::embedded::embed_at(tenant.daemon(), &disk_path, tenant.memory_arena().clone());
    let disk_embedded = tenant.daemon().runtime().handle().block_on(embed).unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let budget = super::Budget { memory: 1024, windows: 16 };
    let limits =
        super::Limits { persist: PERSIST_DEADLINE, mappings: budget, ..super::Limits::default() };
    let (backend, serving) = versions.serve_fork_limited(
        versions.version,
        "disk-discard-budget-vm",
        limits,
        versions.size,
    );
    let windows = [("disk", disk_size)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let runtime = tenant.daemon().runtime().handle().clone();
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");

    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(disk_size));

    // Materialize node 0 into the window via a read fault (creates <= 2 VMAs).
    let page0 = vmm.read_window(0, 0, ps);
    assert_eq!(page0, vec![1u8; ps as usize]);
    let before_vmas = mappings_in(vmm.window_addr(0, 0), disk_size);
    assert!(
        before_vmas <= budget.windows,
        "initial materialized node 0 exceeded budget: {before_vmas} > {}",
        budget.windows
    );

    // Issue 20 alternating 1-page discards inside node 0 (all within 40 * ps <= 640 KiB < node_bytes).
    for page in (0..40u64).step_by(2) {
        assert_eq!(
            runtime.block_on(window.discard("disk", disk_cell.clone(), page * ps, ps)),
            Ok(()),
            "discard at page {page} failed"
        );
    }

    let after_vmas = mappings_in(vmm.window_addr(0, 0), disk_size);
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    assert!(
        after_vmas <= budget.windows,
        "Vm::discard_disk bypassed budget.windows ({}): 20 alternating 1-page discards grew \
         window VMAs from {before_vmas} to {after_vmas}",
        budget.windows
    );
}

/// When `Vm::discard_disk` collapses an over-budget `F_DISK` node that also holds uncommitted
/// dirty guest pages (board 15264), it must keep window VMAs within `budget.windows`, zero the
/// discarded pages in guest memory, preserve every surviving dirty page, keep uncommitted discards
/// uncommitted on crash, and commit both discards and surviving dirty pages cleanly on `commit`.
#[test]
fn disk_discard_over_budget_preserves_dirty_pages_and_uncommitted_semantics() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);

    let disk_path = versions.dir.path().join("f-disk-discard-budget-dirty");
    let disk_size: u64 = 2 << 20;
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        let full: Vec<u8> =
            (0..disk_size / ps).flat_map(|p| vec![((p % 250) as u8) + 1; ps as usize]).collect();
        blocks.write(0, &full).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let budget = super::Budget { memory: 1024, windows: 16 };
    let limits =
        super::Limits { persist: PERSIST_DEADLINE, mappings: budget, ..super::Limits::default() };
    let (backend, serving) = versions.serve_fork_limited(
        versions.version,
        "disk-discard-budget-dirty-vm",
        limits,
        versions.size,
    );
    let windows = [("disk", disk_size)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(disk_size));

    // Materialize node 0 and dirty page 1 (odd) before issuing 20 alternating even-page discards.
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(ps as usize), 0xE7, ps as usize);
    }
    for page in (0..40u64).step_by(2) {
        assert_eq!(
            runtime.block_on(window.discard("disk", disk_cell.clone(), page * ps, ps)),
            Ok(()),
            "discard at page {page} failed"
        );
    }

    let after_vmas = mappings_in(vmm.window_addr(0, 0), disk_size);
    assert!(
        after_vmas <= budget.windows,
        "dirty node discard exceeded budget.windows ({}): {after_vmas}",
        budget.windows
    );
    // Discarded even pages read zeros; surviving dirty page 1 holds 0xE7; untouched odd page 3
    // still holds its original committed byte (`(3 % 250) + 1 = 4`).
    assert_eq!(vmm.read_window(0, 0, ps), vec![0u8; ps as usize]);
    assert_eq!(vmm.read_window(0, 38 * ps, 39 * ps), vec![0u8; ps as usize]);
    assert_eq!(vmm.read_window(0, ps, 2 * ps), vec![0xE7u8; ps as usize]);
    assert_eq!(vmm.read_window(0, 3 * ps, 4 * ps), vec![4u8; ps as usize]);

    // Writing to a previously discarded page after collapse must still trap UFFD-WP and commit.
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add((4 * ps) as usize), 0x9B, ps as usize);
    }
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    for (page, expected) in [(0u64, 0u8), (1, 0xE7), (2, 0), (3, 4), (4, 0x9B), (38, 0)] {
        let mut buf = vec![0u8; ps as usize];
        assert_eq!(fresh_blocks.read(page * ps, &mut buf).unwrap(), ps as usize);
        assert_eq!(buf, vec![expected; ps as usize], "mismatch at page {page}");
    }
}

/// `Vm::resize_disk` calls `disk.blocks.resize(new_size).and_then(|()| disk.blocks.flush())`
/// without first committing `disk.dirty`, durably committing any uncommitted `discard_disk`
/// staged in `disk.blocks` while leaving concurrent dirty guest writes in RAM uncommitted.
/// On crash/reboot before the next `window.commit`, previously committed data on discarded
/// pages is permanently wiped to zeros (and a discarded-then-rewritten page becomes neither
/// old nor new data — silently corrupted to zeros).
#[test]
fn disk_resize_must_not_commit_uncommitted_discard() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);
    let initial_size: u64 = 1 << 20;
    let grown_size: u64 = 2 << 20;
    let window_len: u64 = 4 << 20;

    let disk_path = versions.dir.path().join("f-disk-resize-discard");
    seed_disk_cell(&disk_path, initial_size, |blocks| {
        blocks.write(0, &vec![0xABu8; ps as usize]).unwrap();
        blocks.write(ps, &vec![0xBCu8; ps as usize]).unwrap();
        blocks.write(initial_size - ps, &vec![0x11u8; ps as usize]).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let (backend, serving) = versions.serve_fork(
        versions.version,
        "disk-resize-discard-vm",
        std::time::Duration::from_secs(30),
    );
    let windows = [("disk", window_len)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(initial_size));

    // Materialize node 0, then issue an UNCOMMITTED discard of pages 0 and 1 and rewrite page 1
    // in guest RAM (leaving page 1 dirty in `disk.dirty`, uncommitted).
    assert_eq!(vmm.read_window(0, 0, ps), vec![0xABu8; ps as usize]);
    assert_eq!(runtime.block_on(window.discard("disk", disk_cell.clone(), 0, 2 * ps)), Ok(()));
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(ps as usize), 0xCD, ps as usize);
    }

    // Grow cell capacity and resize the disk online WITHOUT calling `window.commit`.
    runtime.block_on(disk_cell.set_capacity(grown_size * 2)).unwrap();
    assert_eq!(runtime.block_on(window.resize_disk("disk", disk_cell.clone(), grown_size)), Ok(()));

    // Shut down VM without calling `window.commit` (crash before next guest REQ_OP_FLUSH).
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    // Reopen a fresh `BlockDevice`: page 1 must hold either its pre-discard committed bytes
    // (`0xBC`) if resize did not commit dirty state, or its post-rewrite bytes (`0xCD`) if
    // resize committed coherently — NEVER all zeros; and uncommitted discard of page 0 must not
    // have wiped committed `0xAB` without a commit.
    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    assert_eq!(
        fresh_blocks.size().unwrap(),
        grown_size,
        "acknowledged online resize_disk must be durable even when pending_discards is non-empty \
         (board 15661)"
    );
    let mut got0 = vec![0u8; ps as usize];
    let mut got1 = vec![0u8; ps as usize];
    assert_eq!(fresh_blocks.read(0, &mut got0).unwrap(), ps as usize);
    assert_eq!(fresh_blocks.read(ps, &mut got1).unwrap(), ps as usize);
    assert_eq!(
        got0,
        vec![0xABu8; ps as usize],
        "Vm::resize_disk durably committed an uncommitted discard of page 0 (wiped committed 0xAB \
         to zeros without window.commit); page 1 became 0x{:02x} (expected 0xBC or 0xCD)",
        got1[0]
    );
    assert!(
        got1 == vec![0xBCu8; ps as usize] || got1 == vec![0xCDu8; ps as usize],
        "Vm::resize_disk corrupted discarded-then-rewritten page 1 to 0x{:02x} (neither committed \
         0xBC nor dirty 0xCD)",
        got1[0]
    );
}

/// Growing an `F_DISK` disk while uncommitted discards are pending defers the `BlockDevice` flush
/// until `window.commit` (board 15269), at which point the grown size, remaining discards,
/// rewritten dirty pages, and new writes into the grown tail all commit atomically together.
#[test]
fn disk_resize_with_pending_discard_commits_coherently_on_next_commit() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);
    let initial_size: u64 = 1 << 20;
    let grown_size: u64 = 2 << 20;
    let window_len: u64 = 4 << 20;

    let disk_path = versions.dir.path().join("f-disk-resize-discard-commit");
    seed_disk_cell(&disk_path, initial_size, |blocks| {
        blocks.write(0, &vec![0xABu8; ps as usize]).unwrap();
        blocks.write(ps, &vec![0xBCu8; ps as usize]).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let (backend, serving) = versions.serve_fork(
        versions.version,
        "disk-resize-discard-commit-vm",
        std::time::Duration::from_secs(30),
    );
    let windows = [("disk", window_len)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(initial_size));

    // Discard pages 0 and 1, rewrite page 1, grow the disk, read zeros in the grown tail, write
    // into the grown tail, and commit everything coherently.
    assert_eq!(vmm.read_window(0, 0, ps), vec![0xABu8; ps as usize]);
    assert_eq!(runtime.block_on(window.discard("disk", disk_cell.clone(), 0, 2 * ps)), Ok(()));
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(ps as usize), 0xCD, ps as usize);
    }

    runtime.block_on(disk_cell.set_capacity(grown_size * 2)).unwrap();
    assert_eq!(runtime.block_on(window.resize_disk("disk", disk_cell.clone(), grown_size)), Ok(()));

    // Grown tail reads zeros immediately even before flush.
    assert_eq!(vmm.read_window(0, initial_size, initial_size + ps), vec![0u8; ps as usize]);
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(initial_size as usize), 0xEF, ps as usize);
    }

    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    assert_eq!(fresh_blocks.size().unwrap(), grown_size);
    for (off, expected) in [(0u64, 0u8), (ps, 0xCD), (initial_size, 0xEF)] {
        let mut buf = vec![0u8; ps as usize];
        assert_eq!(fresh_blocks.read(off, &mut buf).unwrap(), ps as usize);
        assert_eq!(buf, vec![expected; ps as usize], "mismatch at {off:#x}");
    }
}

/// Board 15661:
/// 1. `F_DISK` `discard` -> `resize_disk` -> clean `detach_disk` -> reopen preserves `grown_size`
///    durably without prematurely committing the uncommitted discard.
/// 2. A failed online `Connection::resize_disk` (e.g. disconnected memory backend) leaves
///    `open_cell.capacity` unchanged rather than diverging ahead of `BlockDevice::size()`.
#[test]
fn disk_resize_with_pending_discard_survives_clean_detach_and_failed_resize_keeps_cell_capacity() {
    use std::os::fd::AsFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    let ps = page_size();
    let versions = Versions::of(&pattern(3, (16 * ps) as usize), 0..0);
    let initial_size: u64 = 1 << 20;
    let grown_size: u64 = 2 << 20;
    let window_len: u64 = 4 << 20;

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();

    // Part A: `discard` -> `resize_disk` -> clean `detach_disk` -> reopen.
    let disk_path = versions.dir.path().join("f-disk-resize-detach-15661");
    seed_disk_cell(&disk_path, initial_size, |blocks| {
        blocks.write(0, &vec![0xABu8; ps as usize]).unwrap();
    });
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let (backend, serving) = versions.serve_fork(
        versions.version,
        "disk-resize-detach-15661-vm",
        std::time::Duration::from_secs(30),
    );
    let windows = [("disk", window_len)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(initial_size));
    assert_eq!(vmm.read_window(0, 0, ps), vec![0xABu8; ps as usize]);
    assert_eq!(runtime.block_on(window.discard("disk", disk_cell.clone(), 0, ps)), Ok(()));
    assert_eq!(runtime.block_on(window.resize_disk("disk", disk_cell.clone(), grown_size)), Ok(()));
    assert_eq!(runtime.block_on(window.detach_disk("disk", disk_cell.clone())), Ok(()));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    assert_eq!(
        fresh_blocks.size().unwrap(),
        grown_size,
        "clean detach after discard + resize_disk must preserve grown_size"
    );
    let mut got0 = vec![0u8; ps as usize];
    assert_eq!(fresh_blocks.read(0, &mut got0).unwrap(), ps as usize);
    assert_eq!(
        got0,
        vec![0xABu8; ps as usize],
        "resize_disk must not commit uncommitted discard of page 0"
    );
    drop(fresh_blocks);
    drop(disk_cell);
    drop(disk_embedded);

    // Part B: failed online `Connection::resize_disk` must leave `open_cell.capacity` unchanged,
    // first attach must still upgrade a legacy unpadded disk cell's quota to `disk_cell_capacity`
    // (board 15833), and attaching an already-padded `F_DISK` cell must preserve raw `OPEN` quota
    // semantics while delivering an initial `CAPACITY` notice with the logical `BlockDevice` size
    // (board 15963, review 534 #3425).
    let expected_cap = cladefs_core::memory::disk_cell_capacity(initial_size);
    assert!(expected_cap > initial_size);
    let fail_disk = versions.dir.path().join("f-disk-resize-fail-15661");
    create_disk_cell(&runtime, &fail_disk, initial_size);
    {
        let embedded = runtime
            .block_on(crate::embedded::embed_at(
                tenant.daemon(),
                &fail_disk,
                tenant.memory_arena().clone(),
            ))
            .unwrap();
        let dev = storage_device::DeviceHolder::new(embedded.device().unwrap());
        let blocks = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        blocks.resize(initial_size).unwrap();
        blocks.write(0, &vec![0x55u8; ps as usize]).unwrap();
        blocks.flush().unwrap();
    }
    let (backend2, serving2) = versions.serve_fork(
        versions.version,
        "disk-resize-fail-15661-vm",
        std::time::Duration::from_secs(30),
    );
    let vmm2 = std::sync::Arc::new(FakeVmm::start_with_wp(&backend2, versions.size, &windows));
    vmm2.serve_maps();

    // First attach upgrades the legacy unpadded disk's quota from `initial_size` to `expected_cap`
    // while advertising logical `initial_size` via `CAPACITY`.
    {
        let (client_sock, srv_sock) = UnixStream::pair().unwrap();
        let srv_tenant = tenant.clone();
        let conn_thread =
            std::thread::spawn(move || crate::server::serve_connection(srv_sock, srv_tenant));
        let client = cladefs_wire::CellClient::over(
            client_sock,
            &fail_disk,
            cladefs_wire::codec::Opening::Create(initial_size, bucket_cell::cell::Kind::Disk),
        )
        .unwrap();
        assert_eq!(client.capacity(), initial_size);
        let vsock_path = versions.dir.path().join("resize-fail-15661-first.vsock");
        let bound = UnixListener::bind(&vsock_path).unwrap();
        client
            .guest_stream(false, false, [0x41; 16], Some("disk"), true, false, bound.as_fd())
            .unwrap();
        drop(bound);
        assert_eq!(client.capacity(), initial_size);
        assert_eq!(
            client.info().unwrap().capacity,
            expected_cap,
            "first F_DISK attach must upgrade legacy disk quota to disk_cell_capacity"
        );
        drop(client);
        conn_thread.join().unwrap();
    }

    // Reconnect to the now-padded disk: `OPEN` preserves raw quota semantics (`expected_cap`),
    // and `guest_stream` immediately updates `client.capacity()` and `on_capacity` to the logical
    // `BlockDevice` size (`initial_size`).
    let (client_sock, srv_sock) = UnixStream::pair().unwrap();
    let srv_tenant = tenant.clone();
    let conn_thread =
        std::thread::spawn(move || crate::server::serve_connection(srv_sock, srv_tenant));
    let client = cladefs_wire::CellClient::over(
        client_sock,
        &fail_disk,
        cladefs_wire::codec::Opening::Create(initial_size, bucket_cell::cell::Kind::Disk),
    )
    .unwrap();
    assert_eq!(
        client.capacity(),
        expected_cap,
        "raw extent OPEN must keep returning the padded cell quota before F_DISK attach"
    );
    let (cap_tx, cap_rx) = std::sync::mpsc::channel();
    client.on_capacity(move |cap, ask| {
        // Test assertion receives capacity notice synchronously before guest_stream returns.
        let _ = cap_tx.send((cap, ask));
    });
    let vsock_path = versions.dir.path().join("resize-fail-15661.vsock");
    let bound = UnixListener::bind(&vsock_path).unwrap();
    client
        .guest_stream(false, false, [0x42; 16], Some("disk"), true, false, bound.as_fd())
        .unwrap();
    drop(bound);
    assert_eq!(
        client.capacity(),
        initial_size,
        "F_DISK guest_stream attach must update client.capacity() to the logical disk size (board 15963)"
    );
    assert_eq!(
        cap_rx
            .try_recv()
            .expect("initial F_DISK CAPACITY notice must arrive before guest_stream returns"),
        (initial_size, false)
    );
    assert_eq!(client.info().unwrap().capacity, expected_cap);

    // Tear down the memory backend so `window.resize_disk` fails.
    let _ = vmm2.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving2, std::time::Duration::from_secs(30));

    let err = runtime
        .block_on(crate::cells::resize(tenant.daemon(), fail_disk.clone(), grown_size))
        .expect_err("online resize_disk must fail once memory backend is disconnected");
    assert_ne!(err, Errno::EINVAL, "expected backend-disconnected resize error, got {err}");
    assert_eq!(
        client.info().unwrap().capacity,
        expected_cap,
        "failed online resize_disk must leave open_cell.capacity unchanged (board 15661)"
    );

    drop(client);
    conn_thread.join().unwrap();
}

/// Clean private anonymous pages written to an `F_DISK` window are reclaimed back to `Entry::Lazy`
/// once `disk_private_bytes` is exceeded after `commit_disk`: their anonymous PTEs are unmapped
/// immediately, later reads re-fault the committed bytes as shared file-backed arena pages, and
/// subsequent writes still trap UFFD-WP and commit cleanly.
#[test]
fn disk_reclaims_clean_private_pages_after_commit_and_reads_back_shared() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);
    let disk_size: u64 = 3 << 20;

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_path = versions.dir.path().join("f-disk-reclaim");
    create_disk_cell(&runtime, &disk_path, disk_size * 4);
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    // `disk_private_bytes = 0` reclaims every clean private node right after each commit.
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 0,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "disk-reclaim-vm", limits, versions.size);
    let windows = [("disk", disk_size)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(disk_size));

    let nb = {
        let dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
        let blocks = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        blocks.node_bytes().next_multiple_of(ps)
    };
    let offsets = [0u64, nb, 2 * nb];
    let base = vmm.window_addr(0, 0) as *mut u8;

    // Write distinct non-zero patterns into 3 different nodes -> private anonymous pages.
    for (i, &off) in offsets.iter().enumerate() {
        let byte = 0x20u8 + i as u8;
        // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
        unsafe {
            std::ptr::write_bytes(base.add(off as usize), byte, ps as usize);
        }
        let addr = vmm.window_addr(0, off);
        assert!(installed(addr), "written page at {off:#x} must be resident");
        assert!(!maps_file_page(addr), "written page at {off:#x} must be private anonymous");
    }

    // Commit -> all 3 clean private nodes are reclaimed back to `Entry::Lazy` (not resident).
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));
    for &off in &offsets {
        let addr = vmm.window_addr(0, off);
        assert!(
            !installed(addr),
            "clean private page at {off:#x} should be reclaimed (unmapped) after commit"
        );
    }

    // Subsequent reads re-fault through `map_node` as shared file-backed arena pages with exact
    // committed bytes.
    for (i, &off) in offsets.iter().enumerate() {
        let byte = 0x20u8 + i as u8;
        assert_eq!(vmm.read_window(0, off, off + ps), vec![byte; ps as usize]);
        let addr = vmm.window_addr(0, off);
        assert!(
            maps_file_page(addr),
            "re-faulted page at {off:#x} should be shared file-backed arena memory"
        );
    }

    // Subsequent write to a shared re-faulted page must still trap UFFD-WP and commit cleanly.
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(offsets[1] as usize), 0xEE, ps as usize);
    }
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));
    assert!(!installed(vmm.window_addr(0, offsets[1])), "second commit must reclaim again");

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    for (off, expected) in [(offsets[0], 0x20u8), (offsets[1], 0xEEu8), (offsets[2], 0x22u8)] {
        let mut buf = vec![0u8; ps as usize];
        assert_eq!(fresh_blocks.read(off, &mut buf).unwrap(), ps as usize);
        assert_eq!(buf, vec![expected; ps as usize], "mismatch at {off:#x}");
    }
}

/// Concurrent reader and writer threads hammering an `F_DISK` window while `commit_disk`
/// aggressively reclaims clean private nodes via atomic `mremap` must never fault with SIGSEGV or
/// lose any committed write.
#[test]
fn disk_reclaim_concurrent_reads_and_writes_never_fault_or_lose_writes() {
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    let ps = page_size();
    let versions = Versions::of(&pattern(1, (16 * ps) as usize), 0..0);
    let disk_size: u64 = 6 << 20;

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_path = versions.dir.path().join("f-disk-reclaim-race");
    create_disk_cell(&runtime, &disk_path, disk_size * 4);
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 0,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "disk-reclaim-race", limits, versions.size);
    let windows = [("disk", disk_size)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(disk_size));

    let nb = {
        let dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
        let blocks = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        blocks.node_bytes().next_multiple_of(ps)
    };
    // Seed node 1 with a known constant byte and commit it so the concurrent reader can verify
    // it never observes zeros or corruption while node 1 is repeatedly reclaimed and re-faulted.
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
    unsafe {
        std::ptr::write_bytes(base.add(nb as usize), 0x5A, ps as usize);
    }
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));

    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let write_nodes = [0u64, 2, 3, 4];
    let last_written: std::sync::Arc<[AtomicU8; 4]> = std::sync::Arc::new([
        AtomicU8::new(0),
        AtomicU8::new(0),
        AtomicU8::new(0),
        AtomicU8::new(0),
    ]);

    let reader = {
        let stop = stop.clone();
        let vmm = vmm.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                // Read node 1 (constantly reclaimed/re-faulted) and verify every byte stays 0x5A.
                let got = vmm.read_window(0, nb, nb + ps);
                assert_eq!(got, vec![0x5Au8; ps as usize], "reader saw corrupted bytes");
            }
        })
    };

    let writer = {
        let stop = stop.clone();
        let last_written = last_written.clone();
        let vmm = vmm.clone();
        std::thread::spawn(move || {
            let mut val: u8 = 1;
            let mut idx: usize = 0;
            let ptrs = write_nodes.map(|n| vmm.window_addr(0, n * nb) as *mut u8);
            while !stop.load(Ordering::Acquire) {
                val = val.wrapping_add(1).max(1);
                let slot = idx % ptrs.len();
                idx = idx.wrapping_add(1);
                // SAFETY: `FakeVmm` keeps the window mapped until `vmm` is dropped.
                unsafe {
                    std::ptr::write_bytes(ptrs[slot], val, ps as usize);
                }
                last_written[slot].store(val, Ordering::Release);
                // Rotate across nodes with a brief pause so commits routinely reclaim clean nodes
                // right as the writer circles back to write them (exercising WP-vs-mremap races).
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        })
    };

    for _ in 0..30 {
        assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));
        std::thread::sleep(std::time::Duration::from_millis(2));
    }

    stop.store(true, Ordering::Release);
    reader.join().unwrap();
    writer.join().unwrap();

    // Final commit after writer stops must capture the final written values cleanly.
    let final_vals = [
        last_written[0].load(Ordering::Acquire),
        last_written[1].load(Ordering::Acquire),
        last_written[2].load(Ordering::Acquire),
        last_written[3].load(Ordering::Acquire),
    ];
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    let fresh_dev = storage_device::DeviceHolder::new(disk_embedded.device().unwrap());
    let fresh_blocks = block_device::BlockDevice::open(fresh_dev, Default::default()).unwrap();
    let mut checks = vec![(nb, 0x5Au8)];
    for (i, &node) in write_nodes.iter().enumerate() {
        checks.push((node * nb, final_vals[i]));
    }
    for (off, expected) in checks {
        let mut buf = vec![0u8; ps as usize];
        assert_eq!(fresh_blocks.read(off, &mut buf).unwrap(), ps as usize);
        assert_eq!(buf, vec![expected; ps as usize], "mismatch at {off:#x}");
    }
}

/// Detaching an `F_DISK` window (`Window::detach_disk`) drops the memory backend's `OpenCell` and
/// `BlockDevice` references (so `release_cell` can close/hand over the cell), is idempotent, lets
/// the disk re-attach preserving its grown size and committed data, and allows `Vm::persist` to
/// snapshot guest RAM cleanly while a disk is attached without disturbing disk contents.
#[test]
fn disk_detach_releases_open_cell_and_allows_reattach_and_persist() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(2, (16 * ps) as usize), 0..0);
    let initial_size: u64 = 1 << 20;
    let grown_size: u64 = 2 << 20;
    let window_len: u64 = 4 << 20;

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_path = versions.dir.path().join("f-disk-detach");
    create_disk_cell(&runtime, &disk_path, initial_size);
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();
    let baseline_refs = std::sync::Arc::strong_count(&disk_cell);

    let (backend, serving) =
        versions.serve_fork(versions.version, "disk-detach-vm", std::time::Duration::from_secs(30));
    let windows = [("disk", window_len)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    let persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(initial_size));
    assert!(
        std::sync::Arc::strong_count(&disk_cell) > baseline_refs,
        "attached disk must hold an OpenCell reference in Vm"
    );

    // Grow, dirty, and commit.
    runtime.block_on(disk_cell.set_capacity(grown_size * 2)).unwrap();
    assert_eq!(runtime.block_on(window.resize_disk("disk", disk_cell.clone(), grown_size)), Ok(()));
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves UFFD faults.
    unsafe {
        std::ptr::write_bytes(base, 0x5A, ps as usize);
        std::ptr::write_bytes(base.add(initial_size as usize), 0xA5, ps as usize);
    }
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));

    // Persisting guest memory while the disk is attached succeeds and leaves disk pages intact.
    protocol::send(&vmm.stream, &FromVmm::Persist { id: None, private: None }, &[]).unwrap();
    let result = persisted.recv().unwrap();
    let version: Result<cladefs_core::CellVersion, _> = serde_json::from_value(result.clone());
    assert!(version.is_ok(), "persist failed with attached disk: {result}");
    assert_eq!(vmm.read_window(0, 0, ps), vec![0x5Au8; ps as usize]);
    assert_eq!(vmm.read_window(0, initial_size, initial_size + ps), vec![0xA5u8; ps as usize]);

    // Detach drops every `OpenCell` reference held by `Vm` and is idempotent.
    assert_eq!(runtime.block_on(window.detach_disk("disk", disk_cell.clone())), Ok(()));
    assert_eq!(
        std::sync::Arc::strong_count(&disk_cell),
        baseline_refs,
        "detach_disk leaked an OpenCell reference in Vm"
    );
    assert_eq!(runtime.block_on(window.detach_disk("disk", disk_cell.clone())), Ok(()));

    // Re-attaching (migration abort path) restores the grown size and committed bytes.
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(grown_size));
    assert_eq!(vmm.read_window(0, 0, ps), vec![0x5Au8; ps as usize]);
    assert_eq!(vmm.read_window(0, initial_size, initial_size + ps), vec![0xA5u8; ps as usize]);

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));
}

#[test]
fn disk_detach_with_inflight_wp_fault_must_not_kill_memory_backend() {
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicBool, Ordering};

    let ps = page_size();
    let versions = Versions::of(&pattern(9, (16 * ps) as usize), 0..0);
    let disk_size: u64 = 1 << 20;
    let window_len: u64 = 2 << 20;

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_path = versions.dir.path().join("f-disk-detach-fault");
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(0, &vec![0x5Au8; ps as usize]).unwrap();
    });
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let (backend, serving) = versions.serve_fork(
        versions.version,
        "disk-detach-fault-vm",
        std::time::Duration::from_secs(30),
    );
    let windows = [("disk", window_len)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");

    // Step 1: Attach disk and handle its initial map (populated node 0 is `Entry::Lazy`).
    let vmm_map = vmm.clone();
    let (attach_tx, attach_rx) = std::sync::mpsc::channel();
    let rt_attach = runtime.clone();
    let win_attach = window.clone();
    let cell_attach = disk_cell.clone();
    std::thread::spawn(move || {
        let _ = attach_tx.send(rt_attach.block_on(win_attach.disk("disk", cell_attach)));
    });
    let (msg, fds) = protocol::recv::<ToVmm>(&vmm_map.stream).unwrap();
    let ToVmm::Map { id, region, entries } = msg else { panic!("expected attach map: {msg:?}") };
    vmm_map.apply(id, region, &entries, &fds);
    assert_eq!(attach_rx.recv().unwrap(), Ok(disk_size));

    let base_addr = vmm.window_addr(0, 0);

    // Step 2: Start `detach_disk` and pause right when `ToVmm::Map(Entry::None)` arrives.
    let (detach_tx, detach_rx) = std::sync::mpsc::channel();
    let rt_detach = runtime.clone();
    let win_detach = window.clone();
    let cell_detach = disk_cell.clone();
    std::thread::spawn(move || {
        let _ = detach_tx.send(rt_detach.block_on(win_detach.detach_disk("disk", cell_detach)));
    });
    let (msg, _fds) = protocol::recv::<ToVmm>(&vmm_map.stream).unwrap();
    let ToVmm::Map { id, region, entries } = msg else { panic!("expected detach map: {msg:?}") };
    assert_eq!(region, 1);
    assert!(matches!(entries.as_slice(), [Entry::None { .. }]), "unexpected entries: {entries:?}");

    // Step 3: While `Vm::answered()` is waiting for `Mapped { id }`, trigger a UFFD fault on
    // lazy page 0 so `Vm::answered()` drains it into `Vm::pending_faults`.
    let faulting = std::sync::Arc::new(AtomicBool::new(false));
    let faulting_t = faulting.clone();
    let fault_thread = std::thread::spawn(move || {
        faulting_t.store(true, Ordering::Release);
        // SAFETY: Page 0 is currently `Entry::Lazy` and owned by `FakeVmm`.
        unsafe { std::ptr::read_volatile(base_addr as *const u8) };
    });
    while !faulting.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    // Give `Vm::answered()` time to read the WP fault from uffd into `pending_faults`.
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Replace the disk window with an unregistered anonymous VMA (identical UFFD state to
    // Firecracker's `Entry::None` / `PROT_NONE`, without crashing this in-process test thread
    // with SIGSEGV when `mmap(MAP_FIXED)` wakes `fault_thread`), then reply `Mapped`.
    // SAFETY: Replaces `FakeVmm`'s own window reservation with unregistered anonymous memory.
    let mapped = unsafe {
        libc::mmap(
            base_addr as *mut libc::c_void,
            window_len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_FIXED | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(mapped, libc::MAP_FAILED);
    protocol::send(&vmm_map.stream, &FromVmm::Mapped { id }, &[]).unwrap();

    assert_eq!(detach_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), Ok(()));

    // Keep answering any subsequent maps, then verify the memory backend stayed alive (did not
    // die trying to `UFFDIO_WRITEPROTECT` the stale pending fault on the unregistered VMA).
    let _persisted = vmm.serve_maps();
    assert_eq!(
        runtime.block_on(window.disk("disk", disk_cell.clone())),
        Ok(disk_size),
        "Vm::detach_disk left a stale WP fault in pending_faults and killed the memory backend"
    );

    fault_thread.join().unwrap();
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    assert_eq!(
        joined_within(serving, std::time::Duration::from_secs(30)),
        Ok(()),
        "memory backend exited with error after detach_disk with in-flight WP fault"
    );
}

#[test]
fn attached_disk_window_refuses_foreign_cell_disk_ops() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(5, (16 * ps) as usize), 0..0);
    let disk_size: u64 = 1 << 20;
    let window_len: u64 = 2 << 20;

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();

    let cell1_path = versions.dir.path().join("f-disk-owner");
    drop(
        runtime
            .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
                &cell1_path,
                disk_size,
                cladefs_core::host_cell::CellOf::New(cladefs_core::host_cell::DEFAULT_TENANT),
                bucket_cell::cell::Kind::Disk,
            ))
            .unwrap(),
    );
    let embedded1 = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &cell1_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let cell1 = embedded1.open_cell().clone();

    let cell2_path = versions.dir.path().join("f-disk-foreign");
    drop(
        runtime
            .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
                &cell2_path,
                disk_size,
                cladefs_core::host_cell::CellOf::New(cladefs_core::host_cell::DEFAULT_TENANT),
                bucket_cell::cell::Kind::Disk,
            ))
            .unwrap(),
    );
    let embedded2 = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &cell2_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let cell2 = embedded2.open_cell().clone();

    let (backend, serving) = versions.serve_fork(
        versions.version,
        "disk-ownership-vm",
        std::time::Duration::from_secs(30),
    );
    let windows = [("disk", window_len)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", cell1.clone())), Ok(disk_size));

    // Write and commit 0x5A to page 0 of cell1's attached disk.
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves UFFD faults.
    unsafe { std::ptr::write_bytes(base, 0x5A, ps as usize) };
    assert_eq!(runtime.block_on(window.commit("disk", cell1.clone())), Ok(()));
    assert_eq!(vmm.read_window(0, 0, ps), vec![0x5Au8; ps as usize]);

    // Foreign-cell `discard`, `commit`, and `resize_disk` on cell1's attached disk must be
    // refused (`EBUSY`), not mutate cell1's disk.
    let discard_res = runtime.block_on(window.discard("disk", cell2.clone(), 0, ps));
    let commit_res = runtime.block_on(window.commit("disk", cell2.clone()));
    let resize_res = runtime.block_on(window.resize_disk("disk", cell2.clone(), disk_size + ps));

    let page0_after = vmm.read_window(0, 0, ps);

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    assert_eq!(
        discard_res,
        Err(cladefs_core::Errno::EBUSY),
        "discard_disk accepted a foreign cell and discarded the attached disk's blocks"
    );
    assert_eq!(
        commit_res,
        Err(cladefs_core::Errno::EBUSY),
        "commit_disk accepted a foreign cell on an attached F_DISK window"
    );
    assert_eq!(
        resize_res,
        Err(cladefs_core::Errno::EBUSY),
        "resize_disk accepted a foreign cell on an attached F_DISK window"
    );
    assert_eq!(page0_after, vec![0x5Au8; ps as usize], "page 0 of cell1's disk was clobbered");
}

/// Guest-tracked dirty runs (`Window::disk` + `Window::commit_dirty`):
/// 1. `commit_dirty` persists guest-reported runs without initial UFFD-WP write protection.
/// 2. Reclaim under a tiny private budget reclaims clean committed nodes back to `Entry::Lazy`
///    while skipping any node holding uncommitted (e.g. un-msynced `mmap`) bytes so nothing is
///    lost.
/// 3. A snapshot/quiesce commit (`Window::commit`, `runs = None`) captures uncommitted private
///    pages via `PAGEMAP_SCAN` so live snapshots and migrations stay complete.
#[test]
fn guest_dirty_commit_snapshot_and_reclaim_preserves_uncommitted() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(5, (16 * ps) as usize), 0..0);
    let disk_size = 4 << 20;
    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let store = versions.dir.path().join("guest_dirty_disk");
    drop(
        runtime
            .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
                &store,
                disk_size,
                cladefs_core::host_cell::CellOf::New(cladefs_core::host_cell::DEFAULT_TENANT),
                bucket_cell::cell::Kind::Disk,
            ))
            .unwrap(),
    );
    let embedded = runtime
        .block_on(crate::embedded::embed_at(tenant.daemon(), &store, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = embedded.open_cell().clone();
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 0,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "guest-dirty-vm", limits, versions.size);
    let windows = [("disk", disk_size)];
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(&backend, versions.size, &windows));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk", disk_cell.clone())), Ok(disk_size));

    // Write node 0 (page 0), node 1 (page 0 + uncommitted page 1), and node 2 (unreported page 0),
    // reporting only node 0 page 0 and node 1 page 0 in `commit_dirty`.
    let node0_off = 0u64;
    let node1_off = 1 << 20;
    let node2_off = 2 << 20;
    let p0 = pattern(0x41, ps as usize);
    let p1a = pattern(0x52, ps as usize);
    let p1b = pattern(0x63, ps as usize);
    let p1c = pattern(0x74, ps as usize);
    let p2 = pattern(0x92, ps as usize);
    // SAFETY: `FakeVmm` owns the window mapping and serves UFFD faults.
    unsafe {
        std::ptr::copy_nonoverlapping(
            p0.as_ptr(),
            vmm.window_addr(0, node0_off) as *mut u8,
            ps as usize,
        );
        std::ptr::copy_nonoverlapping(
            p1a.as_ptr(),
            vmm.window_addr(0, node1_off) as *mut u8,
            ps as usize,
        );
        std::ptr::copy_nonoverlapping(
            p1b.as_ptr(),
            vmm.window_addr(0, node1_off + ps) as *mut u8,
            ps as usize,
        );
        std::ptr::copy_nonoverlapping(
            p2.as_ptr(),
            vmm.window_addr(0, node2_off) as *mut u8,
            ps as usize,
        );
    }
    assert_eq!(
        runtime.block_on(window.commit_dirty(
            "disk",
            disk_cell.clone(),
            vec![node0_off..node0_off + ps, node1_off..node1_off + ps],
        )),
        Ok(())
    );
    // Verify published root IMMEDIATELY after `commit_dirty` (before any snapshot scan!):
    // - reported pages (`node0_off`, `node1_off`) MUST already be durable in the BlockDevice root
    // - unreported pages (`node1_off + ps`, `node2_off`) MUST still read zeros in the root
    let zeros = vec![0u8; ps as usize];
    {
        let dev = storage_device::DeviceHolder::new(
            cladefs_fs::OpenCellDevice::new(disk_cell.clone(), None).unwrap(),
        );
        let mid = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        let mut got = vec![0u8; ps as usize];
        for (off, expected) in
            [(node0_off, &p0), (node1_off, &p1a), (node1_off + ps, &zeros), (node2_off, &zeros)]
        {
            assert_eq!(mid.read(off, &mut got).unwrap(), ps as usize);
            assert_eq!(&got, expected, "post-commit_dirty root mismatch at {off:#x}");
        }
    }
    // Reclaim ran with `disk_private_bytes = 0`:
    // - node 0 is clean and reclaimed back to `Entry::Lazy` (not resident until re-read)
    // - node 1 has uncommitted page 1, so reclaim MUST skip it (stays resident), unprotect &
    //   unregister WP, and preserve both page 0 and page 1
    // - node 2's uncommitted write stays intact
    assert!(
        !installed(vmm.window_addr(0, node0_off)),
        "clean node 0 should be reclaimed back to Entry::Lazy after commit_dirty"
    );
    assert!(
        installed(vmm.window_addr(0, node1_off + ps)),
        "dirty node 1 should stay resident (skipped by reclaim)"
    );
    assert_eq!(vmm.read_window(0, node0_off, node0_off + ps), p0);
    assert_eq!(vmm.read_window(0, node1_off, node1_off + ps), p1a);
    assert_eq!(
        vmm.read_window(0, node1_off + ps, node1_off + 2 * ps),
        p1b,
        "reclaim clobbered uncommitted page in skipped node 1"
    );
    assert_eq!(
        vmm.read_window(0, node2_off, node2_off + ps),
        p2,
        "reclaim clobbered uncommitted bytes in node 2"
    );
    // Verify skipped node 1 remains freely writable after reclaim unregistered WP.
    // SAFETY: `FakeVmm` owns the window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            p1c.as_ptr(),
            vmm.window_addr(0, node1_off + 2 * ps) as *mut u8,
            ps as usize,
        );
    }

    // Now run a snapshot/quiesce commit (`runs = None`): it must scan via PAGEMAP_SCAN and persist
    // node 1's uncommitted pages and node 2's uncommitted bytes into the BlockDevice image too.
    assert_eq!(runtime.block_on(window.commit("disk", disk_cell.clone())), Ok(()));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    let _ = joined_within(serving, std::time::Duration::from_secs(30));

    // Reopen the BlockDevice directly and verify all pages were durably persisted.
    let dev = storage_device::DeviceHolder::new(
        cladefs_fs::OpenCellDevice::new(disk_cell.clone(), None).unwrap(),
    );
    let reopened = block_device::BlockDevice::open(dev, Default::default()).unwrap();
    let mut got = vec![0u8; ps as usize];
    for (off, expected) in [
        (node0_off, &p0),
        (node1_off, &p1a),
        (node1_off + ps, &p1b),
        (node1_off + 2 * ps, &p1c),
        (node2_off, &p2),
    ] {
        assert_eq!(reopened.read(off, &mut got).unwrap(), ps as usize);
        assert_eq!(&got, expected, "mismatch at {off:#x}");
    }
}

/// Live-promoting an ephemeral `Kind::Memory` cell while `ServeMemory` holds it open:
/// 1. Cold-booted standalone ephemeral memory cell -> write pages -> promote live -> `persist`
///    returns real bucket version `v1`, then dirty delta -> `v2` + `SyncCell`.
/// 2. Target forks `v2` ephemerally (`mem2`) + `ServeMemory` -> source exits + `DeleteCell(mem1)`
///    -> target lazily faults all pages from `v2` after `mem1` is deleted.
/// 3. Target promotes its forked ephemeral `mem2` live (with `mem1` already deleted), evicts the
///    extent cache, verifies re-faults through the rebound bucket-backed `OpenCell`, persists
///    `v3`, and migrates a second hop to `mem3`.
/// 4. After `mem2` and `mem3` are deleted, `collector::collect` reaps all bucket objects cleanly.
#[test]
fn live_promote_ephemeral_memory_multi_hop_delete_and_gc() {
    use bucket_cell::Bucket as _;

    let _ = crate::logging::to_stderr();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
    // the environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///live-mem-promote");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let _ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open(
        &dir.path().join("ephemeral"),
    ))
    .unwrap();
    let daemon = crate::Daemon::process();
    let tenant = default_tenant().unwrap();
    let runtime = daemon.runtime().handle().clone();
    let bucket = crate::cells::daemon_bucket().unwrap();
    let ps = page_size();
    let ram_size = 16 * ps;

    let p0 = pattern(0x11, ps as usize);
    let p2_v1 = pattern(0x22, ps as usize);
    let p4 = pattern(0x44, ps as usize);
    let p2_v2 = pattern(0x33, ps as usize);
    let p6 = pattern(0x66, ps as usize);
    let p8 = pattern(0x88, ps as usize);

    // 1. Cold-boot standalone ephemeral `Kind::Memory` cell and serve via `ServeMemory`.
    let mem1_path = dir.path().join("mem1");
    let mem1_id = runtime
        .block_on(cladefs_core::OpenCell::create_ephemeral_closed_on(
            &daemon.host,
            &mem1_path,
            ram_size,
            0,
            bucket_cell::cell::Kind::Memory,
            &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
        ))
        .unwrap();
    let mem1_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &mem1_path, tenant.memory_arena().clone()))
        .unwrap();
    let sock1 = dir.path().join("mem1.sock");
    let listening1 =
        super::Listening { listener: UnixListener::bind(&sock1).unwrap(), socket: sock1.clone() };
    let limits = super::Limits { persist: PERSIST_DEADLINE, ..Default::default() };
    let serving1 = super::serve(listening1, tenant.clone(), mem1_embedded, limits);
    let vmm1 = std::sync::Arc::new(FakeVmm::start(&sock1, ram_size));
    let results1 = vmm1.serve_maps();

    // Write pages while still ephemeral; verify pre-promotion persist stays ephemeral (`version: 0`)
    // and produces own extents that live promotion must carry into the bucket.
    vmm1.store(0, &p0);
    vmm1.store(2 * ps, &p2_v1);
    let eph_snap = vmm1.persist(&results1);
    assert_eq!(eph_snap["version"].as_u64(), Some(0));
    assert_eq!(eph_snap["ephemeral"].as_bool(), Some(true));

    // Live-promote `mem1` while `ServeMemory` holds it open.
    let res1 = runtime.block_on(crate::promote::promote_on(daemon, mem1_path.clone(), 0)).unwrap();
    assert_eq!(res1.cell, mem1_id);
    assert!(res1.segments_uploaded >= 1);
    assert!(!local_cell::host_ephemeral(&mem1_path).unwrap());

    // Idempotent retry on already-promoted live memory cell succeeds with 0 uploads and does not
    // kill the VM.
    let retry1 =
        runtime.block_on(crate::promote::promote_on(daemon, mem1_path.clone(), 0)).unwrap();
    assert_eq!(retry1.cell, mem1_id);
    assert_eq!(retry1.segments_uploaded, 0);

    // Pre-copy persist: write another page and take real bucket version `v1`.
    vmm1.store(4 * ps, &p4);
    let v1_json = vmm1.persist(&results1);
    assert_eq!(v1_json["ephemeral"].as_bool(), Some(false));
    let v1: cladefs_core::CellVersion = serde_json::from_value(v1_json).unwrap();
    assert_ne!(v1.version, 0);
    assert_eq!(v1.cell, mem1_id.id);
    runtime.block_on(crate::cells::sync(daemon, mem1_path.clone())).unwrap();

    // Cutover persist: overwrite page 2 and write page 6 -> real bucket version `v2`.
    vmm1.store(2 * ps, &p2_v2);
    vmm1.store(6 * ps, &p6);
    let v2_json = vmm1.persist(&results1);
    assert_eq!(v2_json["ephemeral"].as_bool(), Some(false));
    let v2: cladefs_core::CellVersion = serde_json::from_value(v2_json).unwrap();
    assert_ne!(v2.version, 0);
    assert_ne!(v2.version, v1.version);
    runtime.block_on(crate::cells::sync(daemon, mem1_path.clone())).unwrap();

    // 2. Target forks `v2` ephemerally (`mem2`) and serves via `ServeMemory`.
    let hop2_root = dir.path().join("hop2-cells");
    std::fs::create_dir_all(&hop2_root).unwrap();
    let (mem2_id, mem2_path) = runtime
        .block_on(crate::cells::fork_ephemeral_of_version_in(
            daemon,
            mem1_id,
            v2.version,
            hop2_root,
            Some(0),
        ))
        .unwrap();
    assert!(local_cell::host_ephemeral(&mem2_path).unwrap());

    // Source VM exits and source deletes `mem1` while `mem2` holds an ephemeral ref on `v2`.
    let _ = vmm1.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving1, std::time::Duration::from_secs(30)).unwrap();
    runtime.block_on(crate::cells::delete(daemon, mem1_path.clone())).unwrap();
    let mem1_head = runtime.block_on(bucket_cell::head::get(&*bucket, mem1_id)).unwrap().unwrap();
    assert!(mem1_head.deleted(), "mem1 head must be marked deleted after DeleteCell");

    // Start target `ServeMemory` on `mem2` and lazily fault in pages AFTER `mem1` was deleted.
    let mem2_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &mem2_path, tenant.memory_arena().clone()))
        .unwrap();
    let sock2 = dir.path().join("mem2.sock");
    let listening2 =
        super::Listening { listener: UnixListener::bind(&sock2).unwrap(), socket: sock2.clone() };
    let serving2 = super::serve(listening2, tenant.clone(), mem2_embedded, limits);
    let vmm2 = std::sync::Arc::new(FakeVmm::start(&sock2, ram_size));
    let results2 = vmm2.serve_maps();

    // Fault page 0 BEFORE live promotion so its `CachedExtent` is already placed in `Vm`'s
    // `Region.pieces`, while leaving page 6 unmapped until AFTER live promotion.
    assert_eq!(vmm2.read(0, ps), p0);
    assert_eq!(vmm2.read(2 * ps, 3 * ps), p2_v2);

    // 3. Hop 2: live-promote forked ephemeral `mem2` while `mem1` is already deleted!
    let res2 = runtime.block_on(crate::promote::promote_on(daemon, mem2_path.clone(), 0)).unwrap();
    assert_eq!(res2.cell, mem2_id);
    assert!(!local_cell::host_ephemeral(&mem2_path).unwrap());

    // Evict all cached extents so subsequent reads/faults MUST page in through the rebound
    // bucket-backed `OpenCell` (verifying `rebind_memory_extents`).
    daemon.host.cache().evict_least_used(None, |_| false);
    assert_eq!(vmm2.read(0, ps), p0);
    assert_eq!(vmm2.read(4 * ps, 5 * ps), p4);
    assert_eq!(vmm2.read(6 * ps, 7 * ps), p6);

    // Dirty another page on hop 2 and persist -> real bucket version `v3` + `SyncCell`.
    vmm2.store(8 * ps, &p8);
    let v3_json = vmm2.persist(&results2);
    assert_eq!(v3_json["ephemeral"].as_bool(), Some(false));
    let v3: cladefs_core::CellVersion = serde_json::from_value(v3_json).unwrap();
    assert_ne!(v3.version, 0);
    runtime.block_on(crate::cells::sync(daemon, mem2_path.clone())).unwrap();

    // Hop 3: fork `(mem2, v3)` ephemerally, shut down + delete `mem2`, verify all pages on `mem3`.
    let hop3_root = dir.path().join("hop3-cells");
    std::fs::create_dir_all(&hop3_root).unwrap();
    let (_mem3_id, mem3_path) = runtime
        .block_on(crate::cells::fork_ephemeral_of_version_in(
            daemon,
            mem2_id,
            v3.version,
            hop3_root,
            Some(0),
        ))
        .unwrap();
    let _ = vmm2.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving2, std::time::Duration::from_secs(30)).unwrap();
    runtime.block_on(crate::cells::delete(daemon, mem2_path.clone())).unwrap();

    let mem3_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &mem3_path, tenant.memory_arena().clone()))
        .unwrap();
    let sock3 = dir.path().join("mem3.sock");
    let listening3 =
        super::Listening { listener: UnixListener::bind(&sock3).unwrap(), socket: sock3.clone() };
    let serving3 = super::serve(listening3, tenant.clone(), mem3_embedded, limits);
    let vmm3 = std::sync::Arc::new(FakeVmm::start(&sock3, ram_size));
    let _results3 = vmm3.serve_maps();
    assert_eq!(vmm3.read(0, ps), p0);
    assert_eq!(vmm3.read(2 * ps, 3 * ps), p2_v2);
    assert_eq!(vmm3.read(4 * ps, 5 * ps), p4);
    assert_eq!(vmm3.read(6 * ps, 7 * ps), p6);
    assert_eq!(vmm3.read(8 * ps, 9 * ps), p8);

    // 4. Exit hop 3 and delete `mem3`; run GC sweeps and confirm zero leaked cell objects remain.
    let _ = vmm3.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving3, std::time::Duration::from_secs(30)).unwrap();
    runtime.block_on(crate::cells::delete(daemon, mem3_path.clone())).unwrap();

    // Two sweeps: first reaps `mem2` and retires its clone ref on `mem1`; second reaps `mem1`.
    runtime.block_on(bucket_cell::collector::collect(&*bucket, 1)).unwrap();
    runtime.block_on(bucket_cell::collector::collect(&*bucket, 1)).unwrap();
    let remaining = runtime.block_on(bucket.list("")).unwrap();
    let cell_objects: Vec<_> = remaining
        .into_iter()
        .filter(|meta| {
            meta.key.starts_with("cells/")
                || meta.key.starts_with("refs/")
                || meta.key.starts_with("ephemeral/")
        })
        .collect();
    assert!(
        cell_objects.is_empty(),
        "GC leaked bucket objects after 3-hop live migration cleanup: {cell_objects:?}"
    );
}

/// Verifies abort safety of live `Kind::Memory` promotion:
/// - Promoting a natively bucket-backed live memory cell returns `ENOTSUP` without killing the VM.
/// - Failing before the commit barrier (e.g. `ephemeral::promote_head` failpoint or
///   `PrepareEphemeralPromotion` + `AbortEphemeralPromotion`) leaves the VM running unharmed and a
///   subsequent retry succeeds.
#[test]
fn live_promote_ephemeral_memory_abort_safety_and_bucket_refusal() {
    let _ = crate::logging::to_stderr();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
    // the environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///live-mem-abort");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let _ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open(
        &dir.path().join("ephemeral"),
    ))
    .unwrap();
    let daemon = crate::Daemon::process();
    let tenant = default_tenant().unwrap();
    let runtime = daemon.runtime().handle().clone();
    let ps = page_size();
    let ram_size = 8 * ps;
    let limits = super::Limits { persist: PERSIST_DEADLINE, ..Default::default() };

    // 1. Natively bucket-backed live memory cell returns ENOTSUP without killing the VM.
    let bucket_path = dir.path().join("native-bucket-mem");
    let bucket_open = runtime
        .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
            &bucket_path,
            ram_size,
            cladefs_core::CellOf::New(0),
            bucket_cell::cell::Kind::Memory,
        ))
        .unwrap();
    runtime.block_on(bucket_open.close());
    let embedded_b = runtime
        .block_on(crate::embedded::embed_at(daemon, &bucket_path, tenant.memory_arena().clone()))
        .unwrap();
    let sock_b = dir.path().join("native-bucket.sock");
    let serving_b = super::serve(
        super::Listening { listener: UnixListener::bind(&sock_b).unwrap(), socket: sock_b.clone() },
        tenant.clone(),
        embedded_b,
        limits,
    );
    let vmm_b = std::sync::Arc::new(FakeVmm::start(&sock_b, ram_size));
    let results_b = vmm_b.serve_maps();
    vmm_b.store(0, &pattern(0xaa, ps as usize));
    let err =
        runtime.block_on(crate::promote::promote_on(daemon, bucket_path.clone(), 0)).unwrap_err();
    assert_eq!(crate::control::errno(&err), Some(Errno::ENOTSUP));
    // VM stayed alive and can still persist a real bucket version.
    let snap_b = vmm_b.persist(&results_b);
    assert_eq!(snap_b["ephemeral"].as_bool(), Some(false));
    assert_ne!(snap_b["version"].as_u64(), Some(0));
    let _ = vmm_b.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving_b, std::time::Duration::from_secs(30)).unwrap();

    // 2. Ephemeral live memory cell: Prepare -> Abort -> Promote succeeds without interrupting VM.
    let eph_path = dir.path().join("abort-eph-mem");
    let eph_id = runtime
        .block_on(cladefs_core::OpenCell::create_ephemeral_closed_on(
            &daemon.host,
            &eph_path,
            ram_size,
            0,
            bucket_cell::cell::Kind::Memory,
            &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
        ))
        .unwrap();
    let embedded_e = runtime
        .block_on(crate::embedded::embed_at(daemon, &eph_path, tenant.memory_arena().clone()))
        .unwrap();
    let sock_e = dir.path().join("abort-eph.sock");
    let serving_e = super::serve(
        super::Listening { listener: UnixListener::bind(&sock_e).unwrap(), socket: sock_e.clone() },
        tenant.clone(),
        embedded_e,
        limits,
    );
    let vmm_e = std::sync::Arc::new(FakeVmm::start(&sock_e, ram_size));
    let results_e = vmm_e.serve_maps();
    let p0 = pattern(0x55, ps as usize);
    vmm_e.store(0, &p0);

    // Prepare + Abort leaves the VM live and ephemeral.
    assert_eq!(
        runtime.block_on(crate::promote::prepare_on(daemon, eph_path.clone(), 0)).unwrap(),
        eph_id
    );
    runtime.block_on(crate::promote::abort_on(daemon, eph_path.clone())).unwrap();
    assert!(local_cell::host_ephemeral(&eph_path).unwrap());
    assert_eq!(vmm_e.read(0, ps), p0);

    // Now promote live and verify real bucket version.
    let promoted =
        runtime.block_on(crate::promote::promote_on(daemon, eph_path.clone(), 0)).unwrap();
    assert_eq!(promoted.cell, eph_id);
    assert!(!local_cell::host_ephemeral(&eph_path).unwrap());
    let v1 = vmm_e.persist(&results_e);
    assert_eq!(v1["ephemeral"].as_bool(), Some(false));
    assert_ne!(v1["version"].as_u64(), Some(0));
    let _ = vmm_e.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving_e, std::time::Duration::from_secs(30)).unwrap();
}

/// Hotbed review 409 #2504: live promotion of an ephemeral memory cell must succeed and keep a
/// valid refill source even when a placed guest-RAM extent was promoted from the tenant arena into
/// `ArenaId::DEFAULT` (via a public base) before live swap resume.
#[test]
fn live_promote_ephemeral_memory_survives_public_extent_promotion() {
    let _ = crate::logging::to_stderr();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
    // the environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///live-mem-pub-promo");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let _ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open(
        &dir.path().join("ephemeral"),
    ))
    .unwrap();
    let daemon = crate::Daemon::process();
    let tenant = default_tenant().unwrap();
    let runtime = daemon.runtime().handle().clone();
    let ps = page_size();
    let ram_size = 8 * ps;
    let limits = super::Limits { persist: PERSIST_DEADLINE, ..Default::default() };

    let p0 = pattern(0x31, ps as usize);
    let p1 = pattern(0x62, ps as usize);

    // 1. Create a bucket-backed base memory cell, write two pages in the same node/extent,
    //    persist real bucket version `v1`, sync, and shut down VM 1.
    let base_path = dir.path().join("base-mem");
    let base_open = runtime
        .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
            &base_path,
            ram_size,
            cladefs_core::CellOf::New(0),
            bucket_cell::cell::Kind::Memory,
        ))
        .unwrap();
    let base_id = base_open.cell();
    runtime.block_on(base_open.close());

    let base_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &base_path, tenant.memory_arena().clone()))
        .unwrap();
    let sock1 = dir.path().join("base.sock");
    let serving1 = super::serve(
        super::Listening { listener: UnixListener::bind(&sock1).unwrap(), socket: sock1.clone() },
        tenant.clone(),
        base_embedded,
        limits,
    );
    let vmm1 = std::sync::Arc::new(FakeVmm::start(&sock1, ram_size));
    let results1 = vmm1.serve_maps();
    vmm1.store(0, &p0);
    vmm1.store(ps, &p1);
    let v1_json = vmm1.persist(&results1);
    let v1: cladefs_core::CellVersion = serde_json::from_value(v1_json).unwrap();
    assert_ne!(v1.version, 0);
    runtime.block_on(crate::cells::sync(daemon, base_path.clone())).unwrap();
    let _ = vmm1.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving1, std::time::Duration::from_secs(30)).unwrap();

    // 2. Fork `(base_id, v1)` ephemerally (`eph_mem`) and start VM 2 under the tenant's arena.
    //    Fault page 0 so `eph_mem`'s guest RAM piece caches and places the shared extent in
    //    `tenant.memory_arena()` while leaving page 1 unfaulted.
    let eph_root = dir.path().join("eph-cells");
    std::fs::create_dir_all(&eph_root).unwrap();
    let (eph_id, eph_path) = runtime
        .block_on(crate::cells::fork_ephemeral_of_version_in(
            daemon,
            base_id,
            v1.version,
            eph_root,
            Some(0),
        ))
        .unwrap();
    let eph_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &eph_path, tenant.memory_arena().clone()))
        .unwrap();
    let sock2 = dir.path().join("eph.sock");
    let serving2 = super::serve(
        super::Listening { listener: UnixListener::bind(&sock2).unwrap(), socket: sock2.clone() },
        tenant.clone(),
        eph_embedded,
        limits,
    );
    let vmm2 = std::sync::Arc::new(FakeVmm::start(&sock2, ram_size));
    let _results2 = vmm2.serve_maps();
    assert_eq!(vmm2.read(0, ps), p0);

    // 3. Collect the shared image extents from `base_path`, mark `base_path` public, reopen it as
    //    a read-only public `OpenCell`, and resolve those extents through `extent_for_list`,
    //    promoting `eph_mem`'s tenant-arena `CachedExtent` into `ArenaId::DEFAULT` while VM 2
    //    still holds the pre-promotion tenant handle.
    let inspect_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &base_path, tenant.memory_arena().clone()))
        .unwrap();
    let inspect_blocks = super::handler::open_blocks(&inspect_embedded).unwrap();
    let (runs, _, lease) = runtime.block_on(inspect_blocks.runs_async_pinned(0, ram_size)).unwrap();
    let shared_extents: Vec<(cladefs_core::ExtentId, u64, u64)> = runs
        .into_iter()
        .filter_map(|(run, contents)| match contents {
            Some(block_device::Contents::Extent { extent, offset }) => Some((
                cladefs_core::ExtentId { cell: extent.cell, sequence: extent.sequence },
                offset,
                run.end - run.start,
            )),
            _ => None,
        })
        .collect();
    assert!(!shared_extents.is_empty(), "expected at least one shared extent in base memory cell");
    drop(lease);
    drop(inspect_blocks);
    inspect_embedded.open_cell().make_public().unwrap();
    drop(inspect_embedded);
    runtime.block_on(local_cell::unclaimed_on(daemon.host.local(), &base_path)).unwrap();

    let pub_cell = runtime.block_on(cladefs_core::OpenCell::open(&base_path)).unwrap();
    assert!(pub_cell.is_public(), "base memory cell must reopen as public");
    for (ext_id, offset, len) in shared_extents {
        let (cached, _) = runtime.block_on(pub_cell.extent_for_list(ext_id, offset, len)).unwrap();
        assert_eq!(cached.arena(), cladefs_core::pages::ArenaId::DEFAULT);
    }
    runtime.block_on(pub_cell.close());

    // 4. Live-promote `eph_mem` (`handle_swap` + `rebind_memory_extents`): must accept the
    //    promoted default-arena `CachedExtent` and update `piece.cached` so subsequent refills
    //    use the reopened bucket-backed cell.
    let res = runtime.block_on(crate::promote::promote_on(daemon, eph_path.clone(), 0)).unwrap();
    assert_eq!(res.cell, eph_id);
    assert!(!local_cell::host_ephemeral(&eph_path).unwrap());

    // 5. Evict all cached extents and fault page 1 (which sits in the promoted extent): MUST page
    //    in cleanly through the reopened bucket-backed cell after the ephemeral handle closed.
    daemon.host.cache().evict_least_used(None, |_| false);
    assert_eq!(vmm2.read(ps, 2 * ps), p1);

    let _ = vmm2.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving2, std::time::Duration::from_secs(30)).unwrap();
}

/// board 15444: on Linux < 6.10, `preadv2(..., RWF_NOWAIT)` on a userfaultfd fails with
/// `EOPNOTSUPP`. Simulate that kernel via seccomp and verify `F_DISK` window attachment
/// (`UFFD_EVENT_REMAP` while waiting for the map), lazy guest RAM and disk faults, persist, and
/// blocking-fd rejection all succeed via the `read(2)` fallback.
#[test]
fn rwf_nowait_eopnotsupp_falls_back_for_faults_and_disk_attach() {
    use std::os::fd::AsFd;

    fault_injection::seccomp::refuse_system_call(
        libc::SYS_preadv2,
        &[(5, libc::RWF_NOWAIT as u32)],
        libc::EOPNOTSUPP as u16,
    );

    let ps = page_size();
    let ram_image = pattern(0x42, (16 * ps) as usize);
    let versions = Versions::of(&ram_image, 4..8);
    let disk_path = versions.dir.path().join("root-disk");
    let disk_size = 16 * ps;
    let disk_page0 = pattern(0x7c, ps as usize);
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(0, &disk_page0).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let (backend, serving) =
        versions.serve_fork(versions.version, "rwf-nowait-vm", PERSIST_DEADLINE);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let persisted = vmm.serve_maps();

    // Attach the F_DISK window: this issues `ToVmm::Map` which `FakeVmm` applies via `mremap`
    // with `UFFD_FEATURE_EVENT_REMAP`, forcing `Uffd::next` to read from the uffd while waiting
    // for the map answer (the exact path that failed with `EOPNOTSUPP` / `EIO` on Linux < 6.10).
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell)), Ok(disk_size));

    // Lazy faults on both guest RAM and the attached disk window must resolve cleanly.
    assert_eq!(vmm.read(0, ps), &ram_image[..ps as usize]);
    assert_eq!(vmm.read(4 * ps, 5 * ps), vec![0u8; ps as usize]);
    assert_eq!(vmm.read_window(0, 0, ps), disk_page0);
    assert_eq!(vmm.read_window(0, ps, 2 * ps), vec![0u8; ps as usize]);

    // Store to guest RAM and persist to exercise the persist-time fault loop as well.
    let updated = pattern(0x99, ps as usize);
    vmm.store(0, &updated);
    let snap = vmm.persist(&persisted);
    assert_ne!(snap["version"].as_u64(), Some(0));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(30)).unwrap();

    // A blocking userfaultfd must still end the memory backend promptly under the fallback.
    let (vmm2, serving2) = versions.restore("rwf-nowait-blocking");
    // SAFETY: Clears O_NONBLOCK on the test's own userfaultfd.
    assert_eq!(unsafe { libc::fcntl(vmm2.uffd().as_raw_fd(), libc::F_SETFL, 0) }, 0);
    assert_eq!(
        joined_within(serving2, std::time::Duration::from_secs(30)),
        Err("its faults: the userfaultfd polls as an error: made blocking".into())
    );
}

/// board 15517: on Linux < 6.7, `ioctl(pagemap, PAGEMAP_SCAN, ...)` returns `ENOTTY`. Simulate
/// that kernel via seccomp and verify `F_DISK` snapshot commit, `reclaim_disk_private`, and guest
/// RAM `persist` all succeed end-to-end via the `/proc/<pid>/pagemap` `pread` fallback.
#[test]
fn pagemap_scan_enotty_falls_back_for_disk_commit_reclaim_and_persist() {
    use std::os::fd::AsFd;

    fault_injection::seccomp::refuse_system_call(
        libc::SYS_ioctl,
        &[(1, super::pagemap::PAGEMAP_SCAN as u32)],
        libc::ENOTTY as u16,
    );

    let ps = page_size();
    let ram_image = pattern(0x31, (16 * ps) as usize);
    let versions = Versions::of(&ram_image, 4..8);
    let disk_path = versions.dir.path().join("pagemap-fallback-disk");
    let disk_size = 16 * ps;
    let initial_page0 = pattern(0x61, ps as usize);
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(0, &initial_page0).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 0,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "pagemap-fallback-vm", limits, versions.size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));
    assert_eq!(vmm.read_window(0, 0, ps), initial_page0);

    // Write page 1 on the F_DISK window, then run a full snapshot commit (`window.commit`, which
    // scans materialized spans via `pagemap::private_runs`) and immediate reclaim
    // (`disk_private_bytes = 0`, which also scans via `pagemap::private_runs`).
    let written = pattern(0x88, ps as usize);
    // SAFETY: `FakeVmm` owns the window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            written.as_ptr(),
            vmm.window_addr(0, ps) as *mut u8,
            ps as usize,
        );
    }
    assert_eq!(runtime.block_on(window.commit("root", disk_cell.clone())), Ok(()));

    // Persist guest RAM (uses `pagemap::private_runs` to find private guest RAM pages).
    let updated_ram = pattern(0xA5, ps as usize);
    vmm.store(0, &updated_ram);
    let snap = vmm.persist(&persisted);
    let snap_version: cladefs_core::CellVersion =
        serde_json::from_value(snap.clone()).unwrap_or_else(|_| panic!("{snap}"));

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(30)).unwrap();

    // Verify both the committed disk page and persisted RAM survived cleanly.
    let dev = storage_device::DeviceHolder::new(
        cladefs_fs::OpenCellDevice::new(disk_cell, None).unwrap(),
    );
    let reopened = block_device::BlockDevice::open(dev, Default::default()).unwrap();
    let mut got = vec![0u8; ps as usize];
    assert_eq!(reopened.read(ps, &mut got).unwrap(), ps as usize);
    assert_eq!(got, written);

    let (vmm2, serving2) = versions.restore_from(snap_version, "pagemap-fallback-restored");
    vmm2.serve_maps();
    assert_eq!(vmm2.read(0, ps), updated_ram);
    assert_eq!(vmm2.read(ps, 2 * ps), ram_image[ps as usize..(2 * ps) as usize]);
    let _ = vmm2.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving2, std::time::Duration::from_secs(30)).unwrap();
}

/// board 15485 & board 15486: F_DISK commits update live Prometheus `/metrics` immediately
/// (commits, committed bytes, flushes, flush phase seconds, sparse chunks), and multi-page node
/// faults install cleanly through concurrent `prefetch_pieces` + batched `UFFDIO_CONTINUE`.
#[test]
fn disk_commits_update_live_metrics_and_batched_faults() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(0x21, (16 * ps) as usize), 0..0);
    let disk_path = versions.dir.path().join("live-metrics-disk");
    let disk_size = 16 * ps;
    let initial: Vec<u8> = (0..10u8).flat_map(|i| vec![0x30 + i; ps as usize]).collect();
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(0, &initial).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let (backend, serving) =
        versions.serve_fork(versions.version, "disk-metrics-vm", PERSIST_DEADLINE);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Read all 10 initial pages through `map_node` -> `prefetch_pieces` -> batched `install_with`.
    assert_eq!(vmm.read_window(0, 0, 10 * ps), initial);

    let parse_counter = |text: &str, name: &str| -> u64 {
        let prefix = format!("{name} ");
        text.lines()
            .find_map(|line| line.strip_prefix(&prefix)?.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("missing metric {name} in:\n{text}"))
    };
    let before = crate::metrics::render_on(daemon);
    let commits_before = parse_counter(&before, "cladefsd_disk_commits_total");
    let bytes_before = parse_counter(&before, "cladefsd_disk_committed_bytes_total");
    let flushes_before = parse_counter(&before, "cladefsd_disk_flushes_total");

    let mut expected = initial.clone();
    let base = vmm.window_addr(0, 0) as *mut u8;
    for i in 0..8u64 {
        let byte = 0xA0 + i as u8;
        expected[(i * ps) as usize..((i + 1) * ps) as usize].fill(byte);
        // SAFETY: `FakeVmm` owns the window mapping and serves its UFFD faults.
        unsafe { std::ptr::write_bytes(base.add((i * ps) as usize), byte, ps as usize) };
    }
    assert_eq!(
        runtime.block_on(window.commit_dirty("root", disk_cell.clone(), vec![0..8 * ps])),
        Ok(())
    );

    // Live commit counters must reflect the commit immediately while the disk is still attached.
    let after = crate::metrics::render_on(daemon);
    assert!(parse_counter(&after, "cladefsd_disk_commits_total") > commits_before);
    assert!(parse_counter(&after, "cladefsd_disk_committed_bytes_total") >= bytes_before + 8 * ps);

    // Detach drains any queued async commit and re-attach confirms committed bytes survive cleanly.
    assert_eq!(runtime.block_on(window.detach_disk("root", disk_cell.clone())), Ok(()));
    let drained = crate::metrics::render_on(daemon);
    assert!(parse_counter(&drained, "cladefsd_disk_flushes_total") > flushes_before);
    assert!(drained.contains("cladefsd_disk_flush_phase_seconds_total{phase=\"write_commit\"} "));
    assert_eq!(runtime.block_on(window.disk("root", disk_cell)), Ok(disk_size));
    assert_eq!(vmm.read_window(0, 0, 10 * ps), expected);

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(30)).unwrap();
}

/// board 15487: Async coalesced `Ordered` commits on `F_DISK`:
/// 1. Rapid `commit_dirty` calls snapshot dirty pages before returning, so an immediate
///    uncommitted guest store afterwards never leaks into the acknowledged commit.
/// 2. `discard` and `resize_disk` fence earlier queued async commits in strict order.
/// 3. Abrupt VMM disconnect right after `commit_dirty` returns `Ok(())` still drains and flushes
///    every acknowledged `Ordered` commit into `BlockDevice` (`doc-12`).
#[test]
fn disk_async_ordered_commits_snapshot_fence_and_survive_vmm_drop() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let versions = Versions::of(&pattern(0x22, (16 * ps) as usize), 0..0);
    let disk_path = versions.dir.path().join("async-ordered-disk");
    let window_size = 16 * ps;
    let initial_size = 8 * ps;
    seed_disk_cell(&disk_path, initial_size, |blocks| {
        blocks.write(0, &vec![0x01u8; (4 * ps) as usize]).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();
    runtime
        .block_on(disk_cell.set_capacity(cladefs_core::memory::memory_capacity(window_size)))
        .unwrap();

    let (backend, serving) =
        versions.serve_fork(versions.version, "disk-async-vm", PERSIST_DEADLINE);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", window_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(initial_size));
    // Fault in the first 4 pages so writes land on materialized nodes.
    let _ = vmm.read_window(0, 0, 4 * ps);
    let base = vmm.window_addr(0, 0) as *mut u8;

    // 1. Rapid sequential `commit_dirty` overwrites on page 0 + adjacent page 1.
    for byte in [0x11u8, 0x22, 0x33] {
        // SAFETY: `FakeVmm` owns the window mapping.
        unsafe { std::ptr::write_bytes(base, byte, ps as usize) };
        assert_eq!(
            runtime.block_on(window.commit_dirty("root", disk_cell.clone(), vec![0..ps])),
            Ok(())
        );
    }
    // SAFETY: `FakeVmm` owns the window mapping.
    unsafe { std::ptr::write_bytes(base.add(ps as usize), 0x44, ps as usize) };
    assert_eq!(
        runtime.block_on(window.commit_dirty("root", disk_cell.clone(), vec![ps..2 * ps])),
        Ok(())
    );

    // 2. Fence: `discard` page 0 right after async commits — must drain first so `0x33` never
    //    overwrites the discard. Then grow the disk and commit the discard + grown page.
    assert_eq!(runtime.block_on(window.discard("root", disk_cell.clone(), 0, ps)), Ok(()));
    assert_eq!(runtime.block_on(window.resize_disk("root", disk_cell.clone(), 12 * ps)), Ok(()));
    // Commit with pending discard (synchronous barrier) + write page 9 in the grown tail.
    // SAFETY: `FakeVmm` owns the window mapping.
    unsafe { std::ptr::write_bytes(base.add((9 * ps) as usize), 0x99, ps as usize) };
    assert_eq!(
        runtime.block_on(window.commit_dirty("root", disk_cell.clone(), vec![9 * ps..10 * ps])),
        Ok(())
    );

    // 2b. `commit_dirty_sync` drains and flushes synchronously before returning (used by
    //     `COMMIT_UPLOADED`).
    // SAFETY: `FakeVmm` owns the window mapping.
    unsafe { std::ptr::write_bytes(base.add((8 * ps) as usize), 0x77, ps as usize) };
    assert_eq!(
        runtime.block_on(window.commit_dirty_sync("root", disk_cell.clone(), vec![8 * ps..9 * ps])),
        Ok(())
    );
    {
        let dev = storage_device::DeviceHolder::new(
            cladefs_fs::OpenCellDevice::new(disk_cell.clone(), None).unwrap(),
        );
        let mid = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        let mut got = vec![0u8; ps as usize];
        assert_eq!(mid.read(8 * ps, &mut got).unwrap(), ps as usize);
        assert_eq!(got, vec![0x77u8; ps as usize]);
    }

    // 3. Snapshot isolation + abrupt VMM exit survival: write `0x55` to page 2, ack via async
    //    `commit_dirty`, IMMEDIATELY overwrite page 2 with uncommitted `0xBB`, and drop the VMM
    //    stream without calling `detach_disk` or `commit`.
    // SAFETY: `FakeVmm` owns the window mapping.
    unsafe { std::ptr::write_bytes(base.add((2 * ps) as usize), 0x55, ps as usize) };
    assert_eq!(
        runtime.block_on(window.commit_dirty("root", disk_cell.clone(), vec![2 * ps..3 * ps])),
        Ok(())
    );
    // SAFETY: `FakeVmm` owns the window mapping.
    unsafe { std::ptr::write_bytes(base.add((2 * ps) as usize), 0xBB, ps as usize) };
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(30)).unwrap();

    // Reopen `BlockDevice` directly on `disk_cell` and verify every invariant:
    let dev = storage_device::DeviceHolder::new(
        cladefs_fs::OpenCellDevice::new(disk_cell, None).unwrap(),
    );
    let reopened = block_device::BlockDevice::open(dev, Default::default()).unwrap();
    assert_eq!(reopened.size().unwrap(), 12 * ps);
    let mut got = vec![0u8; ps as usize];
    for (page, expected) in [(0u64, 0x00u8), (1, 0x44), (2, 0x55), (3, 0x01), (9, 0x99)] {
        assert_eq!(reopened.read(page * ps, &mut got).unwrap(), ps as usize);
        assert_eq!(
            got,
            vec![expected; ps as usize],
            "reopened F_DISK mismatch at page {page}: expected {expected:#x}"
        );
    }
}

/// board 15558:
/// 1. Concurrent cold UFFD faults on distinct `BlockDevice` nodes overlap their `bring_in` futures
///    in parallel instead of serializing behind a single thread.
/// 2. Hot faults (an unmapped node whose backing part is already in `ExtentCache`, and an
///    `Entry::Zeros` node) complete immediately while multiple cold faults remain blocked in-flight.
/// 3. Barrier operations (`discard`, `commit_dirty`, `detach_disk`) drain in-flight cold faults
///    before mutating mappings or `BlockDevice`, and `cladefsd_uffd_faults_in_flight` returns to 0.
#[test]
fn concurrent_uffd_cold_faults_overlap_do_not_block_hot_faults_and_fence_barriers() {
    use std::os::fd::AsFd;
    use std::time::Duration;

    let ps = page_size();
    let versions = Versions::of(&pattern(0x31, (16 * ps) as usize), 0..0);
    let disk_seed_path = versions.dir.path().join("concurrent-cold-faults-seed");
    let disk_fork_path = versions.dir.path().join("concurrent-cold-faults-fork");

    // Probe BlockDevice logical node size (~680 KiB) and size disk to 6 nodes.
    let probe_path = versions.dir.path().join("probe-node-size");
    let nb =
        seed_disk_cell(&probe_path, 64 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let disk_size = 6 * nb;
    let disk_capacity = cladefs_core::memory::memory_capacity(disk_size);

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();

    // Seed a REAL bucket-backed `Kind::Disk` cell with separate uploaded segments for nodes 0+1,
    // node 2, node 3, and node 4, then delete the parent directory and fork the uploaded version
    // into a fresh cold directory with ZERO local segment files so every cold UFFD fault exercises
    // real `ObjectBucket::object_get_range` GETs (board 15558 AC #2, review 395 finding 2406).
    let parent_cell = runtime
        .block_on(crate::cells::create(
            daemon,
            disk_seed_path.clone(),
            disk_capacity,
            bucket_cell::layout::CellId { tenant: cladefs_core::host_cell::DEFAULT_TENANT, id: 0 },
            (None, bucket_cell::cell::Kind::Disk, None, false),
        ))
        .unwrap();
    let list_seg_keys = || -> std::collections::BTreeSet<String> {
        runtime
            .block_on(bucket_cell::testing::objects(&*bucket, parent_cell, "segment"))
            .into_iter()
            .map(|m| m.key)
            .collect()
    };
    let (eid0, seg_key_0, seg_key_2, seg_key_3, disk_version) = {
        let seed_embedded = runtime
            .block_on(crate::embedded::embed_at(
                daemon,
                &disk_seed_path,
                tenant.memory_arena().clone(),
            ))
            .unwrap();
        let dev = storage_device::DeviceHolder::new(seed_embedded.device().unwrap());
        let blocks = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        blocks.resize(disk_size).unwrap();

        let segs_before = list_seg_keys();
        // Round 1: contiguous run spanning node 0 and node 1 (faulting node 0 warms the shared
        // part in ExtentCache while leaving node 1 unmapped yet hot).
        let mut span01 = vec![0xA0u8; (nb + ps) as usize];
        span01[nb as usize..].fill(0xA1);
        blocks.write(0, &span01).unwrap();
        blocks.flush().unwrap();
        let _ = runtime.block_on(seed_embedded.open_cell().make_version(None)).unwrap();
        runtime.block_on(crate::cells::uploaded(seed_embedded.open_cell())).unwrap();
        let segs_after_0 = list_seg_keys();
        let seg_key_0 = segs_after_0
            .difference(&segs_before)
            .last()
            .expect("round 1 must upload a bucket segment for nodes 0+1")
            .clone();

        // Round 2: node 2 in its own uploaded bucket segment.
        blocks.write(2 * nb, &vec![0xA2u8; ps as usize]).unwrap();
        blocks.flush().unwrap();
        let _ = runtime.block_on(seed_embedded.open_cell().make_version(None)).unwrap();
        runtime.block_on(crate::cells::uploaded(seed_embedded.open_cell())).unwrap();
        let segs_after_2 = list_seg_keys();
        let seg_key_2 = segs_after_2
            .difference(&segs_after_0)
            .last()
            .expect("round 2 must upload a distinct bucket segment for node 2")
            .clone();

        // Round 3: node 3 in its own uploaded bucket segment.
        blocks.write(3 * nb, &vec![0xA3u8; ps as usize]).unwrap();
        blocks.flush().unwrap();
        let _ = runtime.block_on(seed_embedded.open_cell().make_version(None)).unwrap();
        runtime.block_on(crate::cells::uploaded(seed_embedded.open_cell())).unwrap();
        let segs_after_3 = list_seg_keys();
        let seg_key_3 = segs_after_3
            .difference(&segs_after_2)
            .last()
            .expect("round 3 must upload a distinct bucket segment for node 3")
            .clone();

        // Round 4: node 4 + final version (node 5 stays all zeros).
        blocks.write(4 * nb, &vec![0xA4u8; ps as usize]).unwrap();
        blocks.flush().unwrap();
        let eid0 = match blocks.runs(0, ps).unwrap().into_iter().next() {
            Some((_, Some(block_device::Contents::Extent { extent, .. }))) => {
                cladefs_core::ExtentId { cell: extent.cell, sequence: extent.sequence }
            }
            other => panic!("expected extent at 0, got {other:?}"),
        };
        let disk_version = runtime.block_on(seed_embedded.open_cell().make_version(None)).unwrap();
        runtime.block_on(crate::cells::uploaded(seed_embedded.open_cell())).unwrap();
        drop(blocks);
        drop(seed_embedded);
        (eid0, seg_key_0, seg_key_2, seg_key_3, disk_version)
    };
    assert_ne!(seg_key_2, seg_key_3, "nodes 2 and 3 must reside in distinct bucket segments");
    cladefs_core::host_cell::dropped_versions_on(
        &daemon.host,
        parent_cell,
        &std::collections::BTreeSet::from([disk_version]),
    );
    std::fs::remove_dir_all(&disk_seed_path).unwrap();
    runtime
        .block_on(crate::cells::fork_version(
            daemon,
            (parent_cell, disk_version),
            disk_size,
            (&disk_fork_path, Some(cladefs_core::host_cell::DEFAULT_TENANT), None),
        ))
        .unwrap();
    // Evict any cached parts left over from seeding the parent so the fork starts 100% cold
    // and every demand fault must fetch directly from `ObjectBucket::object_get_range`.
    daemon.host.cache().evict_least_used(None, |_| false);

    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_fork_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();
    runtime.block_on(disk_cell.set_capacity(disk_capacity)).unwrap();

    let (backend, serving) =
        versions.serve_fork(versions.version, "concurrent-faults-vm", PERSIST_DEADLINE);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    let parse_metric = |body: &str, name: &str| -> u64 {
        body.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok())
            .unwrap_or_else(|| panic!("metric {name:?} missing in:\n{body}"))
    };
    let queue_before = parse_metric(
        &crate::metrics::render_on(daemon),
        "cladefsd_uffd_fault_queue_seconds_count ",
    );
    let win_base = vmm.window_addr(0, 0) as u64;

    // Warm node 0 first so the shared extent part covering node 1 is already present in
    // `ExtentCache`, while node 1 itself remains unmapped (`Entry::Lazy`).
    assert_eq!(vmm.read_window(0, 0, ps), vec![0xA0u8; ps as usize]);

    // Gate BOTH real bucket `ObjectBucket::object_get_range` bounded GETs (for nodes 2 and 3 in
    // distinct bucket segments) so the test proves true overlapping bucket GETs inside the bucket
    // backend (board 15558 AC #2, review 380 #2308, review 393 #2376, review 395 #2406).
    let (started2_rx, release2_tx, _clear2) =
        bucket_cell::object_bucket::test_hooks::on_bounded_get_range(&seg_key_2);
    let (started3_rx, release3_tx, _clear3) =
        bucket_cell::object_bucket::test_hooks::on_bounded_get_range(&seg_key_3);

    let vmm2 = std::sync::Arc::clone(&vmm);
    let reader2 = std::thread::spawn(move || vmm2.read_window(0, 2 * nb, 2 * nb + ps));
    let vmm3 = std::sync::Arc::clone(&vmm);
    let reader3 = std::thread::spawn(move || vmm3.read_window(0, 3 * nb, 3 * nb + ps));

    // AC #2: BOTH cold faults must be actively inside `ObjectBucket::object_get_range` concurrently
    // BEFORE either gate is released (impossible if Vm::run, HostFetcher, or bucket GETs serialize).
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), started2_rx).await })
        .expect("node 2 bucket GET did not start in parallel")
        .unwrap();
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), started3_rx).await })
        .expect("node 3 bucket GET did not start in parallel")
        .unwrap();
    assert!(
        bucket_cell::object_bucket::test_hooks::active_bounded_get_ranges() >= 2,
        "expected >= 2 overlapping ObjectBucket::object_get_range requests in progress"
    );

    assert_eq!(super::handler::test_hooks::vm_inflight_faults(win_base), 2);
    let mid_metrics = crate::metrics::render_on(daemon);
    assert!(
        parse_metric(&mid_metrics, "cladefsd_uffd_faults_in_flight ") >= 2,
        "expected >= 2 in-flight cold faults while nodes 2 & 3 are gated:\n{mid_metrics}"
    );

    // AC #1: Hot faults (unmapped node 1 whose part is already in ExtentCache, and Entry::Zeros
    // node 5) must resolve within a bounded timeout while nodes 2 and 3 remain blocked inside
    // `read_part` (review 380 finding 2308).
    let vmm_hot = std::sync::Arc::clone(&vmm);
    let (hot_tx, hot_rx) = std::sync::mpsc::channel();
    let hot_thread = std::thread::spawn(move || {
        let p1 = vmm_hot.read_window(0, nb, nb + ps);
        let p5 = vmm_hot.read_window(0, 5 * nb, 5 * nb + ps);
        let _ = hot_tx.send((p1, p5));
    });
    let (hot1, hot5) = hot_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("hot faults blocked behind in-flight cold read_part");
    hot_thread.join().unwrap();
    assert_eq!(hot1, vec![0xA1u8; ps as usize]);
    assert_eq!(hot5, vec![0x00u8; ps as usize]);

    // Board 16673 AC #4: a guest-tracked `Ordered` commit on already-materialized pages must not
    // drain or wait for unrelated in-flight cold UFFD faults (`nodes 2 & 3` still gated in bucket
    // GETs).
    let committed5 = vec![0x5Eu8; ps as usize];
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping (`5 * nb + ps <= disk_size`).
    unsafe {
        std::ptr::copy_nonoverlapping(
            committed5.as_ptr(),
            vmm.window_addr(0, 5 * nb) as *mut u8,
            ps as usize,
        );
    }
    let t_commit = std::time::Instant::now();
    assert_eq!(
        runtime.block_on(window.commit_dirty("root", disk_cell.clone(), vec![5 * nb..5 * nb + ps])),
        Ok(())
    );
    assert!(
        t_commit.elapsed() < Duration::from_secs(2),
        "guest-tracked Ordered commit stalled for {:?} behind unrelated cold faults",
        t_commit.elapsed()
    );
    assert_eq!(super::handler::test_hooks::vm_inflight_faults(win_base), 2);
    assert_eq!(vmm.read_window(0, 5 * nb, 5 * nb + ps), committed5);

    // AC #3: Synchronize on actual `discard_disk` barrier entry, release ONLY node 2, and prove
    // `discard_disk` remains blocked until node 3 also drains (review 380 finding 2307).
    let (discard_entered_rx, _clear_discard) =
        super::handler::test_hooks::on_discard_barrier_entered(win_base);
    let rt_barrier = runtime.clone();
    let win_barrier = window.clone();
    let cell_barrier = disk_cell.clone();
    let barrier_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier_flag = std::sync::Arc::clone(&barrier_done);
    let barrier_thread = std::thread::spawn(move || {
        let res = rt_barrier.block_on(win_barrier.discard("root", cell_barrier, 4 * nb, ps));
        barrier_flag.store(true, std::sync::atomic::Ordering::Release);
        res
    });
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), discard_entered_rx).await })
        .expect("discard_disk did not reach barrier entry")
        .unwrap();
    // Release node 2 alone: reader 2 completes, while discard must STILL wait for node 3.
    release2_tx.send(()).unwrap();
    assert_eq!(reader2.join().unwrap(), vec![0xA2u8; ps as usize]);
    std::thread::sleep(Duration::from_millis(25));
    assert!(
        !barrier_done.load(std::sync::atomic::Ordering::Acquire),
        "discard barrier returned before the second in-flight cold fault drained"
    );
    assert_eq!(super::handler::test_hooks::vm_inflight_faults(win_base), 1);

    // Release node 3: reader 3 and the fenced discard barrier both complete cleanly.
    release3_tx.send(()).unwrap();
    assert_eq!(reader3.join().unwrap(), vec![0xA3u8; ps as usize]);
    assert_eq!(barrier_thread.join().unwrap(), Ok(()));
    assert_eq!(vmm.read_window(0, 4 * nb, 4 * nb + ps), vec![0x00u8; ps as usize]);

    // Per-VM in-flight fault count returns to 0 after drain (independent of any parallel tests;
    // review 380 finding 2309).
    assert_eq!(
        super::handler::test_hooks::vm_inflight_faults(win_base),
        0,
        "this VM's in-flight cold fault count must return to 0 after drain"
    );
    let after_metrics = crate::metrics::render_on(daemon);
    assert!(
        parse_metric(&after_metrics, "cladefsd_uffd_fault_queue_seconds_count ")
            >= queue_before + 2,
        "expected >= 2 resolved cold faults recorded in queue histogram"
    );

    // Review 380 finding 2292 + review 387 finding 2340: require actual eviction of node 0's
    // already-mapped extent part, observe the real bucket refill triggered by `process_vm_readv`
    // inside `commit_dirty`, and bound completion so a nested-fault deadlock fails fast.
    let (cached0, _) = disk_cell
        .try_extent_for_list_hot(eid0, 0, ps)
        .unwrap()
        .expect("node 0 extent must be cached before eviction");
    assert!(cached0.evict() > 0, "expected node 0 part eviction before commit_dirty");
    drop(cached0);
    let (copy_fill_rx, copy_release_tx, _clear0) =
        bucket_cell::object_bucket::test_hooks::on_bounded_get_range(&seg_key_0);
    let rt_commit = runtime.clone();
    let win_commit = window.clone();
    let cell_commit = disk_cell.clone();
    let (commit_tx, commit_rx) = std::sync::mpsc::channel();
    let commit_thread = std::thread::spawn(move || {
        let res = rt_commit.block_on(win_commit.commit_dirty("root", cell_commit, vec![0..ps]));
        let _ = commit_tx.send(res);
    });
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), copy_fill_rx).await })
        .expect("commit_dirty did not trigger expected cold bucket refill on evicted page 0")
        .unwrap();
    copy_release_tx.send(()).unwrap();
    let commit_res = commit_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("commit_dirty deadlocked on nested evicted-page copy fault");
    commit_thread.join().unwrap();
    assert_eq!(commit_res, Ok(()));

    assert_eq!(runtime.block_on(window.detach_disk("root", disk_cell)), Ok(()));
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, Duration::from_secs(30)).unwrap();
}

/// board 15559: Host-side sequential `BlockDevice` node lookahead warms subsequent logical nodes
/// into `ExtentCache` across 2 MiB extent boundaries without blocking `Vm::run`, is immediately
/// suppressed whenever the memory governor reports pressure, and drops all cell references before
/// `detach_disk` returns even while lookahead work is in flight (review 380 #2299/#2305,
/// review 387 #2339).
#[test]
fn disk_sequential_node_lookahead_warms_across_extents_and_respects_governor() {
    use std::os::fd::AsFd;
    use std::time::Duration;

    let ps = page_size();
    let versions = Versions::of(&pattern(0x41, (16 * ps) as usize), 0..0);
    let disk_path = versions.dir.path().join("sequential-lookahead-disk");
    let probe_path = versions.dir.path().join("probe-lookahead-node");
    let nb =
        seed_disk_cell(&probe_path, 64 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    // 10 logical nodes (~6.8 MiB) written as distinct 1-node chunks so sequential reads cross
    // multiple extent boundaries (> 2 MiB max_extent_blocks).
    let disk_size = 10 * nb;
    let eid3 = seed_disk_cell(&disk_path, disk_size, |blocks| {
        for n in 0..10u64 {
            blocks.write(n * nb, &vec![(0x50 + n) as u8; ps as usize]).unwrap();
            blocks.flush().unwrap();
        }
        match blocks.runs(3 * nb, ps).unwrap().into_iter().next() {
            Some((_, Some(block_device::Contents::Extent { extent, .. }))) => {
                cladefs_core::ExtentId { cell: extent.cell, sequence: extent.sequence }
            }
            other => panic!("expected extent at {:#x}, got {other:?}", 3 * nb),
        }
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    // Capture exact baseline strong count BEFORE cloning `disk_cell` or attaching to `Vm`
    // (review 387 finding 2339).
    let baseline_refs = std::sync::Arc::strong_count(disk_embedded.open_cell());
    let disk_cell = disk_embedded.open_cell().clone();
    runtime
        .block_on(disk_cell.set_capacity(cladefs_core::memory::memory_capacity(disk_size)))
        .unwrap();

    let (backend, serving) =
        versions.serve_fork(versions.version, "lookahead-vm", PERSIST_DEADLINE);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    let parse_metric = |body: &str, name: &str| -> u64 {
        body.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok())
            .unwrap_or_else(|| panic!("metric {name:?} missing in:\n{body}"))
    };
    let warmed_before =
        parse_metric(&crate::metrics::render_on(daemon), "cladefsd_disk_lookahead_extents_total ");

    // Fault nodes 0, 1, 2 sequentially -> lookahead warms untouched future nodes 3 & 4 into
    // `ExtentCache` across extent boundaries.
    for n in 0..3u64 {
        assert_eq!(vmm.read_window(0, n * nb, n * nb + ps), vec![(0x50 + n) as u8; ps as usize]);
    }
    // Directly verify BOTH the metric AND actual `ExtentCache` residency of untouched node 3
    // (review 380 finding 2305).
    use cladefs_core::dax::Source as _;
    let mut node3_resident = false;
    let mut warmed_after = warmed_before;
    for _ in 0..80 {
        warmed_after = parse_metric(
            &crate::metrics::render_on(daemon),
            "cladefsd_disk_lookahead_extents_total ",
        );
        if let Ok(Some((cached, _))) = disk_cell.try_extent_for_list_hot(eid3, 0, ps) {
            cached.each_present(0..1, &mut |_| node3_resident = true);
        }
        if warmed_after > warmed_before && node3_resident {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        node3_resident,
        "expected sequential lookahead to populate untouched node 3 into ExtentCache"
    );
    assert!(
        warmed_after > warmed_before,
        "expected sequential disk node faults to warm lookahead extents into ExtentCache \
         (before={warmed_before}, after={warmed_after})"
    );

    // AC #2: Under memory governor pressure, sequential lookahead is suppressed immediately.
    struct ResetPressure<'a>(&'a crate::Daemon);
    impl Drop for ResetPressure<'_> {
        fn drop(&mut self) {
            crate::governor::set_pressured_for_test(self.0, false);
        }
    }
    let _reset = ResetPressure(daemon);
    crate::governor::set_pressured_for_test(daemon, true);
    let suppressed_before = parse_metric(
        &crate::metrics::render_on(daemon),
        "cladefsd_disk_lookahead_suppressed_total ",
    );
    // Non-sequential jump to node 6 resets lookahead, then sequential fault on node 7 triggers
    // lookahead check which must be suppressed by governor pressure.
    assert_eq!(vmm.read_window(0, 6 * nb, 6 * nb + ps), vec![0x56u8; ps as usize]);
    assert_eq!(vmm.read_window(0, 7 * nb, 7 * nb + ps), vec![0x57u8; ps as usize]);
    let suppressed_after = parse_metric(
        &crate::metrics::render_on(daemon),
        "cladefsd_disk_lookahead_suppressed_total ",
    );
    assert!(
        suppressed_after > suppressed_before,
        "expected lookahead suppression counter to increment under governor pressure \
         (before={suppressed_before}, after={suppressed_after})"
    );
    drop(_reset);

    // Review 380 #2299 + review 387 #2339 + review 389 #2365 + review 393 #2383 + review 395
    // #2407 + review 396 #2417: gate the lookahead worker inside `blocks.upgrade()` (owning
    // `Arc<BlockDevice>` -> `Arc<OpenCell>`), install a controlled cleanup acknowledgement in
    // `Drop` that runs BEFORE `blocks` drops and BEFORE `leave_task()`, observe both entry into
    // `LookaheadTracker::abort_and_wait` AND the server's exact reply boundary `(active_after_fence,
    // cell_refs_at_reply)` captured on the server thread right after `stop_and_wait_lookahead()`
    // and right before returning `Ok(Ok(()))`, proving deterministically with zero scheduler-timing
    // dependence that removing the wait loop fails `assert!(!active_after_fence)` and that zero
    // lookahead refs survive at the reply boundary.
    let win_base = vmm.window_addr(0, 0) as u64;
    let (lookup_started_rx, lookup_release_tx, cancelling_rx, finish_tx, _clear_lookup) =
        super::handler::test_hooks::on_lookahead_lookup(win_base);
    let (detach_waiting_rx, _clear_detach_waiting) =
        super::handler::test_hooks::on_detach_waiting_for_lookahead(win_base);
    let (detach_boundary_rx, _clear_detach_boundary) =
        super::handler::test_hooks::on_detach_reply_boundary(win_base);
    assert_eq!(vmm.read_window(0, 8 * nb, 8 * nb + ps), vec![0x58u8; ps as usize]);
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), lookup_started_rx).await })
        .expect("sequential fault on node 8 did not enter lookahead tree lookup")
        .unwrap();
    let rt_detach = runtime.clone();
    let win_detach = window.clone();
    let cell_detach = disk_cell.clone();
    let (detach_tx, detach_rx) = std::sync::mpsc::channel();
    let detach_thread = std::thread::spawn(move || {
        let res = rt_detach.block_on(win_detach.detach_disk("root", cell_detach));
        let _ = detach_tx.send(res);
    });
    // Wait for `detach_disk` to abort the lookahead task (hitting `LookupCleanupGate::drop`) AND
    // explicitly observe `detach_disk` entering `LookaheadTracker::abort_and_wait` while
    // `state.tasks > 0`.
    cancelling_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("detach_disk did not cancel the gated lookahead worker");
    detach_waiting_rx.recv_timeout(Duration::from_secs(5)).expect(
        "detach_disk did not enter LookaheadTracker::abort_and_wait while worker was active",
    );
    assert!(
        matches!(detach_boundary_rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
        "detach_disk reached the reply boundary before the cancelled lookahead worker finished"
    );
    finish_tx.send(()).unwrap();
    let (active_after_fence, cell_refs_at_reply) = detach_boundary_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("detach_disk did not reach reply boundary after lookahead cleanup was released");
    assert!(
        !active_after_fence,
        "detach_disk crossed stop_and_wait_lookahead() while a lookahead/reclaim worker was still active"
    );
    // At the server reply boundary (before this test drops `disk_cell` and while `detach_disk`
    // holds `&Arc<OpenCell>` in the RPC payload), `baseline_refs` + test `disk_cell` + RPC
    // `cell_detach` leaves zero extra lookahead/reclaim references.
    assert_eq!(
        cell_refs_at_reply,
        baseline_refs + 2,
        "detach_disk replied while an OpenCell reference from an active lookahead task was still held"
    );
    let detach_res = detach_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("detach_disk hung after lookahead cleanup was released");
    detach_thread.join().unwrap();
    assert_eq!(detach_res, Ok(()));
    drop(disk_cell);
    assert_eq!(
        std::sync::Arc::strong_count(disk_embedded.open_cell()),
        baseline_refs,
        "detach_disk leaked an OpenCell reference from an active lookahead task"
    );
    drop(lookup_release_tx);
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, Duration::from_secs(30)).unwrap();
}

/// Direct `vhost`-style `ioeventfd` + `irqfd` `F_DISK` commit virtqueue (`F_COMMIT_VQ`):
/// verifies attach, normal `COMMIT_DIRTY` kick -> irqfd completion + persistence, hostile invalid
/// flags returning `EINVAL` without terminating the VM, `SyncCommitQueue`, and `DetachCommitQueue`.
#[cfg(target_os = "linux")]
#[test]
fn direct_commit_virtqueue_persists_dirty_runs_and_syncs_state() {
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};

    let ps = page_size();
    let versions = Versions::of(&vec![0u8; (16 * ps) as usize], 0..0);
    let disk_path = versions.dir.path().join("vq-commit-disk");
    let window_size = 16 * ps;
    let initial_size = 8 * ps;
    seed_disk_cell(&disk_path, initial_size, |blocks| {
        blocks.write(0, &vec![0u8; (4 * ps) as usize]).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();
    runtime
        .block_on(disk_cell.set_capacity(cladefs_core::memory::memory_capacity(window_size)))
        .unwrap();

    let (backend, serving) =
        versions.serve_fork(versions.version, "vq-commit-vm", PERSIST_DEADLINE);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", window_size)],
    ));

    // Custom map/reply router on `vmm.stream` so we can assert `CommitQueue*` replies directly.
    let (cq_tx, cq_rx) = std::sync::mpsc::channel::<ToVmm>();
    let vmm_reader = vmm.clone();
    std::thread::spawn(move || {
        while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
            match message {
                ToVmm::Map { id, region, entries } => vmm_reader.apply(id, region, &entries, &fds),
                msg @ (ToVmm::CommitQueueAttached { .. }
                | ToVmm::CommitQueueRefused { .. }
                | ToVmm::CommitQueueState { .. }) => {
                    let _ = cq_tx.send(msg);
                }
                ToVmm::Persisted { .. } | ToVmm::Ready => {}
            }
        }
    });

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(initial_size));

    // Allocate two eventfds: `kick` (ioeventfd) and `call` (irqfd).
    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
    let kick_fd =
        unsafe { OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC)) };
    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
    let call_fd =
        unsafe { OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC)) };

    // Lay out split virtqueue (size 64) in guest RAM page 0..4 (GPA 0..4*ps).
    let qsize = 64u16;
    let desc_gpa = 0u64;
    let avail_gpa = 1024u64;
    let used_gpa = 2048u64;
    let req_gpa = ps;
    let runs_gpa = ps + 64;
    let resp_gpa = ps + 256;
    let ram = vmm.base.as_ptr();

    // Hostile attach with overlapping rings must be refused.
    protocol::send(
        &vmm.stream,
        &FromVmm::AttachCommitQueue {
            id: 100,
            device: "root".into(),
            size: qsize,
            desc_table: desc_gpa,
            avail_ring: desc_gpa + 16,
            used_ring: used_gpa,
            next_avail: 0,
            next_used: 0,
        },
        &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
    )
    .unwrap();
    assert!(matches!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueRefused { id: 100, .. }
    ));

    // Hostile attach with non-eventfd descriptors must be refused.
    let mut pipe_fds = [0 as RawFd; 2];
    // SAFETY: Creates a temporary pipe to verify non-eventfd rejection.
    assert_eq!(unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: Owns the two fresh pipe descriptors.
    let (pipe_r, pipe_w) =
        unsafe { (OwnedFd::from_raw_fd(pipe_fds[0]), OwnedFd::from_raw_fd(pipe_fds[1])) };
    protocol::send(
        &vmm.stream,
        &FromVmm::AttachCommitQueue {
            id: 101,
            device: "root".into(),
            size: qsize,
            desc_table: desc_gpa,
            avail_ring: avail_gpa,
            used_ring: used_gpa,
            next_avail: 0,
            next_used: 0,
        },
        &[pipe_r.as_raw_fd(), pipe_w.as_raw_fd()],
    )
    .unwrap();
    assert!(matches!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueRefused { id: 101, .. }
    ));
    drop((pipe_r, pipe_w));

    protocol::send(
        &vmm.stream,
        &FromVmm::AttachCommitQueue {
            id: 1,
            device: "root".into(),
            size: qsize,
            desc_table: desc_gpa,
            avail_ring: avail_gpa,
            used_ring: used_gpa,
            next_avail: 0,
            next_used: 0,
        },
        &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
    )
    .unwrap();
    assert_eq!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueAttached { id: 1 }
    );

    let write_ram = |gpa: u64, bytes: &[u8]| {
        // SAFETY: `FakeVmm` owns guest RAM mapping `[0, versions.size)`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ram.add(gpa as usize), bytes.len())
        };
    };
    let read_u32 = |gpa: u64| -> u32 {
        let mut b = [0u8; 4];
        // SAFETY: `FakeVmm` owns guest RAM mapping `[0, versions.size)`.
        unsafe { std::ptr::copy_nonoverlapping(ram.add(gpa as usize), b.as_mut_ptr(), 4) };
        u32::from_le_bytes(b)
    };
    let read_u16 = |gpa: u64| -> u16 {
        let mut b = [0u8; 2];
        // SAFETY: `FakeVmm` owns guest RAM mapping `[0, versions.size)`.
        unsafe { std::ptr::copy_nonoverlapping(ram.add(gpa as usize), b.as_mut_ptr(), 2) };
        u16::from_le_bytes(b)
    };
    let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&next.to_le_bytes());
        write_ram(desc_gpa + u64::from(idx) * 16, &b);
    };
    let wait_irq = |fd: RawFd| {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: Polls our owned `call_fd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, 5000) };
        assert!(rc > 0, "timed out waiting for commit virtqueue irqfd");
        let mut count = 0u64;
        // SAFETY: Reads 8-byte counter from our owned `call_fd`.
        assert_eq!(unsafe { libc::read(fd, (&mut count as *mut u64).cast(), 8) }, 8);
        assert!(count >= 1);
    };
    let kick = |fd: RawFd| {
        let one = 1u64;
        // SAFETY: Writes 8-byte increment to our owned `kick_fd`.
        assert_eq!(unsafe { libc::write(fd, (&one as *const u64).cast(), 8) }, 8);
    };

    // Write `0xAB` to disk page 1 and `0xCD` to disk page 3, then submit via queue 0.
    let disk_base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the disk window mapping.
    unsafe {
        std::ptr::write_bytes(disk_base.add(ps as usize), 0xAB, ps as usize);
        std::ptr::write_bytes(disk_base.add((3 * ps) as usize), 0xCD, ps as usize);
    }
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(
        &cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes(),
    );
    hdr[4..8].copy_from_slice(&2u32.to_le_bytes());
    write_ram(req_gpa, &hdr);
    let mut runs_raw = [0u8; 32];
    runs_raw[0..8].copy_from_slice(&ps.to_le_bytes());
    runs_raw[8..16].copy_from_slice(&ps.to_le_bytes());
    runs_raw[16..24].copy_from_slice(&(3 * ps).to_le_bytes());
    runs_raw[24..32].copy_from_slice(&ps.to_le_bytes());
    write_ram(runs_gpa, &runs_raw);
    write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());
    put_desc(0, req_gpa, 8, 1, 1);
    put_desc(1, runs_gpa, 32, 1, 2);
    put_desc(2, resp_gpa, 4, 2, 0);
    write_ram(avail_gpa + 4, &0u16.to_le_bytes());
    write_ram(avail_gpa + 2, &1u16.to_le_bytes());
    kick(kick_fd.as_raw_fd());
    wait_irq(call_fd.as_raw_fd());

    assert_eq!(read_u16(used_gpa + 2), 1);
    assert_eq!(read_u32(used_gpa + 4), 0);
    assert_eq!(read_u32(used_gpa + 8), 4);
    assert_eq!(read_u32(resp_gpa), 0);

    // Hostile request with unknown flags must return EINVAL without killing the VM.
    let mut bad_hdr = [0u8; 8];
    bad_hdr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    bad_hdr[4..8].copy_from_slice(&0u32.to_le_bytes());
    write_ram(req_gpa, &bad_hdr);
    write_ram(resp_gpa, &0u32.to_le_bytes());
    put_desc(3, req_gpa, 8, 1, 4);
    put_desc(4, resp_gpa, 4, 2, 0);
    write_ram(avail_gpa + 6, &3u16.to_le_bytes());
    write_ram(avail_gpa + 2, &2u16.to_le_bytes());
    kick(kick_fd.as_raw_fd());
    wait_irq(call_fd.as_raw_fd());

    assert_eq!(read_u16(used_gpa + 2), 2);
    assert_eq!(read_u32(resp_gpa), cladefs_core::Errno::EINVAL.raw().cast_unsigned());

    // Hostile request with unaligned dirty run must return EINVAL without panicking flush worker.
    let mut unaligned_hdr = [0u8; 8];
    unaligned_hdr[0..4].copy_from_slice(
        &cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes(),
    );
    unaligned_hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
    let mut unaligned_run = [0u8; 16];
    unaligned_run[0..8].copy_from_slice(&ps.to_le_bytes());
    unaligned_run[8..16].copy_from_slice(&(ps - 512).to_le_bytes());
    write_ram(req_gpa, &unaligned_hdr);
    write_ram(runs_gpa, &unaligned_run);
    write_ram(resp_gpa, &0u32.to_le_bytes());
    put_desc(5, req_gpa, 8, 1, 6);
    put_desc(6, runs_gpa, 16, 1, 7);
    put_desc(7, resp_gpa, 4, 2, 0);
    write_ram(avail_gpa + 8, &5u16.to_le_bytes());
    write_ram(avail_gpa + 2, &3u16.to_le_bytes());
    kick(kick_fd.as_raw_fd());
    wait_irq(call_fd.as_raw_fd());

    assert_eq!(read_u16(used_gpa + 2), 3);
    assert_eq!(read_u32(resp_gpa), cladefs_core::Errno::EINVAL.raw().cast_unsigned());

    // SyncCommitQueue must return exact ring indices (3, 3) and report the dirty response page.
    let resp_page = resp_gpa & !(ps - 1);
    protocol::send(&vmm.stream, &FromVmm::SyncCommitQueue { id: 2, device: "root".into() }, &[])
        .unwrap();
    assert_eq!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueState {
            id: 2,
            next_avail: 3,
            next_used: 3,
            dirty_pages: vec![resp_page],
            dirty_all: false,
        }
    );
    // DetachCommitQueue with no further writes reports empty dirty_pages.
    protocol::send(&vmm.stream, &FromVmm::DetachCommitQueue { id: 3, device: "root".into() }, &[])
        .unwrap();
    assert_eq!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueState {
            id: 3,
            next_avail: 3,
            next_used: 3,
            dirty_pages: Vec::new(),
            dirty_all: false,
        }
    );

    // DetachCommitQueue on an already-detached device must be refused rather than returning zeros.
    protocol::send(&vmm.stream, &FromVmm::DetachCommitQueue { id: 30, device: "root".into() }, &[])
        .unwrap();
    assert!(matches!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueRefused { id: 30, .. }
    ));

    // Re-attach and inject an impossible avail_idx advance (> queue size); Sync must refuse it
    // and mark the backend broken so the VM cannot resume with a dead worker.
    protocol::send(
        &vmm.stream,
        &FromVmm::AttachCommitQueue {
            id: 4,
            device: "root".into(),
            size: qsize,
            desc_table: desc_gpa,
            avail_ring: avail_gpa,
            used_ring: used_gpa,
            next_avail: 3,
            next_used: 3,
        },
        &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
    )
    .unwrap();
    assert_eq!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueAttached { id: 4 }
    );
    write_ram(avail_gpa + 2, &(3u16 + qsize + 5).to_le_bytes());
    protocol::send(&vmm.stream, &FromVmm::SyncCommitQueue { id: 5, device: "root".into() }, &[])
        .unwrap();
    assert!(matches!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueRefused { id: 5, .. }
    ));

    // Vm must terminate on its own with an error once `vq_broken` is set on Sync drain failure
    // (without the VMM closing its socket), preventing a failed snapshot from resuming a dead VQ.
    assert!(joined_within(serving, std::time::Duration::from_secs(30)).is_err());

    let dev = storage_device::DeviceHolder::new(
        cladefs_fs::OpenCellDevice::new(disk_cell, None).unwrap(),
    );
    let reopened = block_device::BlockDevice::open(dev, Default::default()).unwrap();
    let mut got = vec![0u8; ps as usize];
    assert_eq!(reopened.read(ps, &mut got).unwrap(), ps as usize);
    assert_eq!(got, vec![0xABu8; ps as usize]);
    assert_eq!(reopened.read(3 * ps, &mut got).unwrap(), ps as usize);
    assert_eq!(got, vec![0xCDu8; ps as usize]);
}

/// board 15654: when `ExtentCache` already holds a disk's metadata and data extents, `attach_disk`
/// pre-warms the `BlockDevice` radix tree non-blockingly and sequential hot faults batch multiple
/// contiguous nodes into fewer coalesced `ToVmm::Map` IPCs, while single-node discard and
/// `detach_disk` preserve per-node isolation and drop all cell references cleanly.
#[test]
fn disk_hot_sequential_batching_and_attach_tree_warm() {
    use std::os::fd::AsFd;
    use std::time::Duration;

    let ps = page_size();
    let versions = Versions::of(&pattern(0x41, (16 * ps) as usize), 0..0);
    let disk_path = versions.dir.path().join("hot-batch-disk");
    let probe_path = versions.dir.path().join("probe-hot-batch-node");
    let nb =
        seed_disk_cell(&probe_path, 64 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let nodes = 8u64;
    let disk_size = nodes * nb;

    // Populate an 8-node disk with distinct byte patterns per node and flush.
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        for n in 0..nodes {
            blocks.write(n * nb, &vec![(0x30 + n) as u8; nb as usize]).unwrap();
        }
        blocks.flush().unwrap();
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let baseline_refs = std::sync::Arc::strong_count(disk_embedded.open_cell());
    let disk_cell = disk_embedded.open_cell().clone();
    runtime
        .block_on(disk_cell.set_capacity(cladefs_core::memory::memory_capacity(disk_size)))
        .unwrap();

    // VM 1 warms all 8 nodes (metadata + data extents) into ExtentCache.
    let (backend1, serving1) =
        versions.serve_fork(versions.version, "hot-batch-warm", PERSIST_DEADLINE);
    let vmm1 = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend1,
        versions.size,
        &[("root", disk_size)],
    ));
    let _p1 = vmm1.serve_maps();
    let win1 = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(win1.disk("root", disk_cell.clone())), Ok(disk_size));
    for n in 0..nodes {
        assert_eq!(vmm1.read_window(0, n * nb, n * nb + ps), vec![(0x30 + n) as u8; ps as usize]);
    }
    assert_eq!(runtime.block_on(win1.detach_disk("root", disk_cell.clone())), Ok(()));
    let _ = vmm1.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm1);
    joined_within(serving1, Duration::from_secs(30)).unwrap();

    // VM 2 attaches the same warm cell (fresh empty BlockDevice tree cache) -> `attach_disk`
    // pre-warms resident radix-tree nodes, and sequential reads batch multiple nodes per Map IPC.
    let (backend2, serving2) =
        versions.serve_fork(versions.version, "hot-batch-vm2", PERSIST_DEADLINE);
    let vmm2 = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend2,
        versions.size,
        &[("root", disk_size)],
    ));
    let _p2 = vmm2.serve_maps();
    let win2 = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(win2.disk("root", disk_cell.clone())), Ok(disk_size));
    // Give the non-blocking `spawn_disk_tree_warm` task a brief moment to populate the 8 leaves.
    std::thread::sleep(Duration::from_millis(50));

    let maps_before = vmm2.window_maps.load(std::sync::atomic::Ordering::Relaxed);
    for n in 0..nodes {
        assert_eq!(vmm2.read_window(0, n * nb, n * nb + ps), vec![(0x30 + n) as u8; ps as usize]);
    }
    let maps_after = vmm2.window_maps.load(std::sync::atomic::Ordering::Relaxed);
    let maps_sent = maps_after - maps_before;
    // 8 sequential nodes ramp 1 -> 2 -> 4 -> 1 = at most 4 ToVmm::Map IPCs (strictly < 8).
    assert!(
        maps_sent < nodes as usize,
        "expected sequential hot batching to use fewer than {nodes} Map IPCs, got {maps_sent}"
    );

    // Per-node discard on a node mapped inside a multi-node batch zeroes ONLY that node while
    // leaving its neighbours untouched.
    assert_eq!(runtime.block_on(win2.discard("root", disk_cell.clone(), 4 * nb, nb)), Ok(()));
    assert_eq!(vmm2.read_window(0, 4 * nb, 4 * nb + ps), vec![0u8; ps as usize]);
    assert_eq!(vmm2.read_window(0, 3 * nb, 3 * nb + ps), vec![0x33u8; ps as usize]);
    assert_eq!(vmm2.read_window(0, 5 * nb, 5 * nb + ps), vec![0x35u8; ps as usize]);

    assert_eq!(runtime.block_on(win2.detach_disk("root", disk_cell.clone())), Ok(()));
    drop(disk_cell);
    assert_eq!(
        std::sync::Arc::strong_count(disk_embedded.open_cell()),
        baseline_refs,
        "detach_disk must release all OpenCell references after tree warm and hot batching"
    );
    let _ = vmm2.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm2);
    joined_within(serving2, Duration::from_secs(30)).unwrap();
}

/// board 15747: if a `GUEST_STREAM` (`F_DISK`) connection releases its `Arc<OpenCell>` before the
/// VM's memory backend detaches or tears down (e.g. concurrent stream close and VMM exit), `Vm` /
/// `Disk` / `CommitWorker` teardown must drop `BlockDevice` first and close the final `OpenCell`
/// asynchronously on the Tokio runtime rather than running `OpenCell::drop` synchronously on
/// `thread 'cladefsd memory'`.
#[test]
fn attached_disk_releases_final_open_cell_asynchronously_on_vm_teardown() {
    use std::os::fd::AsFd;
    use std::time::Duration;

    let ps = page_size();
    let versions = Versions::of(&pattern(0x52, (16 * ps) as usize), 0..0);
    let disk_size: u64 = 1 << 20;
    let disk_path = versions.dir.path().join("fdisk-async-release");

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();

    let disk_cell = std::sync::Arc::new(
        runtime
            .block_on(cladefs_core::open_cell::Opening::here().unwrap().create_kind(
                &disk_path,
                disk_size,
                cladefs_core::host_cell::CellOf::New(cladefs_core::host_cell::DEFAULT_TENANT),
                bucket_cell::cell::Kind::Disk,
            ))
            .unwrap(),
    );
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    disk_cell.on_close(move || {
        let name = std::thread::current().name().map(str::to_owned);
        let in_tokio = tokio::runtime::Handle::try_current().is_ok();
        let _ = closed_tx.send((name, in_tokio));
    });

    let (backend, serving) =
        versions.serve_fork(versions.version, "fdisk-async-release-vm", PERSIST_DEADLINE);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();
    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Write page 0 and enqueue an async ordered commit so `CommitWorker` is also active.
    let base = vmm.window_addr(0, 0) as *mut u8;
    // SAFETY: `FakeVmm` owns the window mapping and serves UFFD faults.
    unsafe { std::ptr::write_bytes(base, 0x5B, ps as usize) };
    assert_eq!(
        runtime.block_on(window.commit_dirty("root", disk_cell.clone(), vec![0..ps])),
        Ok(())
    );

    // Release the caller's `Arc<OpenCell>` BEFORE detaching or stopping the VM, reproducing the
    // board 15747 race where `Connection` calls `open_cell::release` while `Vm` still holds refs.
    runtime.block_on(cladefs_core::open_cell::release(disk_cell));
    assert!(
        closed_rx.try_recv().is_err(),
        "OpenCell must still be held open by the attached F_DISK before Vm tears down"
    );

    // Tear down the VMM without `detach_disk`: `Vm` / `Disk` / `CommitWorker` drop the final
    // `Arc<OpenCell>` and must close it asynchronously on the Tokio runtime (zero sync drop panic).
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    drop(vmm);
    joined_within(serving, Duration::from_secs(30)).unwrap();

    let (close_thread, closed_in_tokio) = closed_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("attached F_DISK OpenCell must close asynchronously after Vm teardown");
    assert!(
        closed_in_tokio,
        "OpenCell closed synchronously outside Tokio on thread {close_thread:?}"
    );
    assert_ne!(
        close_thread.as_deref(),
        Some("cladefsd memory"),
        "OpenCell must not close synchronously on thread 'cladefsd memory'"
    );
    assert!(
        close_thread.as_deref().is_none_or(|n| !n.starts_with("cladefsd disk ")),
        "OpenCell must not close synchronously on a disk commit pool thread ({close_thread:?})"
    );

    // Reopen the cell immediately to confirm clean close and durability of the async commit.
    let reopened_cell = std::sync::Arc::new(
        runtime
            .block_on(cladefs_core::open_cell::Opening::here().unwrap().open(&disk_path))
            .expect("reopen F_DISK cell after asynchronous close"),
    );
    let dev = storage_device::DeviceHolder::new(
        cladefs_fs::OpenCellDevice::new(reopened_cell.clone(), None).unwrap(),
    );
    let reopened = block_device::BlockDevice::open(dev, Default::default()).unwrap();
    let mut got = vec![0u8; ps as usize];
    assert_eq!(reopened.read(0, &mut got).unwrap(), ps as usize);
    assert_eq!(got, vec![0x5Bu8; ps as usize]);
    drop(reopened);
    runtime.block_on(cladefs_core::open_cell::release(reopened_cell));
}

/// board 15725: `Vm::quiesce_commit_queue_publish` must pump `drain_ready_cold_faults`,
/// `deferred_cold_faults`, and `pending_faults` so an in-progress `write_vq_completion` holding
/// `publish_gate` and parked in `Peer::write_mem` on a lazy guest RAM page wakes immediately and
/// releases `publish_gate` (setting `*stopped = true`) well before the 2-second timeout.
#[test]
fn quiesce_commit_queue_publish_drains_queued_and_inflight_faults() {
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    let ps = page_size();
    let image_size: u64 = 3 << 20;
    let versions = Versions::of(&pattern(0x5A, image_size as usize), 0..0);

    let fork_path = versions.dir.path().join("quiesce-publish-vm");
    MemoryCell::open_forked(&versions.socket, &fork_path, versions.version, versions.size)
        .unwrap()
        .close()
        .unwrap();
    let backend = versions.dir.path().join("quiesce-publish-vm.sock");
    let listener = UnixListener::bind(&backend).unwrap();
    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let cell = runtime
        .block_on(crate::embedded::embed_at(daemon, &fork_path, tenant.memory_arena().clone()))
        .unwrap();
    let listening = super::Listening { listener, socket: backend.clone() };
    let limits = super::Limits { persist: PERSIST_DEADLINE, ..super::Limits::default() };

    let vmm_size = versions.size;
    let vmm_thread = std::thread::spawn(move || FakeVmm::start(&backend, vmm_size));
    let mut vm = super::handler::TestVm::connect(listening, tenant.clone(), cell, limits).unwrap();
    let vmm = Arc::new(vmm_thread.join().unwrap());
    let _persisted = vmm.serve_maps();

    let node_size = vm.ram_node_bytes();
    assert!(
        3 * node_size <= versions.size,
        "test image ({}) must cover at least three RAM nodes ({} each)",
        versions.size,
        node_size
    );

    // Case 1: worker holding `publish_gate` faults on a lazy RAM page whose fault was already
    // drained into `Vm::pending_faults` (leaving kernel `uffd` empty).
    {
        let peer = vm.clone_peer().unwrap();
        let publish_gate = Arc::new(Mutex::new(false));
        let worker_gate = Arc::clone(&publish_gate);
        let target = vmm.addr(0) as u64;
        let payload = 0x1122_3344u32.to_le_bytes();
        let (locked_tx, locked_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _guard = worker_gate.lock().unwrap();
            let _ = locked_tx.send(());
            peer.write_mem(target, &payload)
        });
        locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let fault_addr = vm.queue_next_fault_into_pending(Duration::from_secs(5)).unwrap();
        assert_eq!(fault_addr & !(ps - 1), target);

        let (elapsed, stopped) = vm.quiesce_publish_gate(publish_gate).unwrap();
        assert!(
            stopped,
            "quiesce_commit_queue_publish must acquire publish_gate and set *stopped = true \
             after draining pending_faults (elapsed={elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "quiesce_commit_queue_publish took {elapsed:?} instead of draining pending_faults"
        );
        worker.join().unwrap().unwrap();
        assert_eq!(vmm.read(0, 4), payload);
    }

    // Case 2: worker holding `publish_gate` faults on a cold lazy RAM node already dispatched as
    // an asynchronous cold fault in `Vm::inflight_faults` (completing via `cold_done_rx`).
    {
        daemon.host.cache().evict_least_used(None, |_| false);
        let peer = vm.clone_peer().unwrap();
        let publish_gate = Arc::new(Mutex::new(false));
        let worker_gate = Arc::clone(&publish_gate);
        let target = vmm.addr(node_size) as u64;
        let payload = 0x5566_7788u32.to_le_bytes();
        let (locked_tx, locked_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _guard = worker_gate.lock().unwrap();
            let _ = locked_tx.send(());
            peer.write_mem(target, &payload)
        });
        locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let (fault_addr, dispatched_async) =
            vm.admit_next_fault_async(Duration::from_secs(5)).unwrap();
        assert_eq!(fault_addr & !(ps - 1), target);
        assert!(
            dispatched_async,
            "expected cold node 1 fault to dispatch into Vm::inflight_faults"
        );

        let (elapsed, stopped) = vm.quiesce_publish_gate(publish_gate).unwrap();
        assert!(
            stopped,
            "quiesce_commit_queue_publish must acquire publish_gate and set *stopped = true \
             after draining inflight_faults (elapsed={elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "quiesce_commit_queue_publish took {elapsed:?} instead of draining inflight_faults"
        );
        worker.join().unwrap().unwrap();
        assert_eq!(vmm.read(node_size, node_size + 4), payload);
    }

    // Case 3: worker holding `publish_gate` faults on a lazy RAM node queued in
    // `Vm::deferred_cold_faults`.
    {
        let peer = vm.clone_peer().unwrap();
        let publish_gate = Arc::new(Mutex::new(false));
        let worker_gate = Arc::clone(&publish_gate);
        let target = vmm.addr(2 * node_size) as u64;
        let payload = 0x99AA_BBCCu32.to_le_bytes();
        let (locked_tx, locked_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _guard = worker_gate.lock().unwrap();
            let _ = locked_tx.send(());
            peer.write_mem(target, &payload)
        });
        locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let fault_addr = vm.queue_next_fault_into_deferred(Duration::from_secs(5)).unwrap();
        assert_eq!(fault_addr & !(ps - 1), target);

        let (elapsed, stopped) = vm.quiesce_publish_gate(publish_gate).unwrap();
        assert!(
            stopped,
            "quiesce_commit_queue_publish must acquire publish_gate and set *stopped = true \
             after draining deferred_cold_faults (elapsed={elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "quiesce_commit_queue_publish took {elapsed:?} instead of draining \
             deferred_cold_faults"
        );
        worker.join().unwrap().unwrap();
        assert_eq!(vmm.read(2 * node_size, 2 * node_size + 4), payload);
    }

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    drop(vm);
    drop(vmm);
}

/// board 15775: a VMM with `UFFD_FEATURE_EVENT_REMAP` applying the initial non-empty
/// `ToVmm::Map(Entry::Lazy)` via atomic `mremap(MREMAP_MAYMOVE | MREMAP_FIXED)` blocks in kernel
/// `userfaultfd_event_wait_completion` until `cladefsd` reads `UFFD_EVENT_REMAP`. `Vm::connect`
/// must drain `uffd` while awaiting `FromVmm::Mapped` so handshake completes promptly instead of
/// deadlocking until `connect_deadline`.
#[test]
fn handshake_drains_uffd_event_remap_during_initial_lazy_map() {
    use std::time::{Duration, Instant};

    let ps = page_size();
    let ram_size = 4 * ps;
    let payload = pattern(0x6b, ram_size as usize);
    let versions = Versions::of(&payload, 0..0);
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        connect: Duration::from_secs(3),
        ..super::Limits::default()
    };
    let (sock, serving) =
        versions.serve_fork_limited(versions.version, "remap-handshake", limits, ram_size);

    let uffd = userfaultfd_with(true);
    let base_ptr = reserve(ram_size);
    let stream = UnixStream::connect(&sock).unwrap();
    let region = GuestRegion {
        base_host_virt_addr: base_ptr.as_ptr() as u64,
        size: ram_size as usize,
        offset: 0,
        page_size: ps as usize,
        pmem_id: None,
        guest_phys_addr: None,
    };
    protocol::send(&stream, &FromVmm::Handshake { regions: vec![region] }, &[uffd.as_raw_fd()])
        .unwrap();

    let started = Instant::now();
    let mut saw_lazy = false;
    loop {
        let (msg, _fds) = protocol::recv::<ToVmm>(&stream).unwrap();
        match msg {
            ToVmm::Map { id, region: 0, entries } => {
                for entry in entries {
                    let Entry::Lazy { offset, len } = entry else {
                        continue;
                    };
                    saw_lazy = true;
                    let addr = base_ptr.as_ptr() as u64 + offset;
                    // Stage + UFFDIO_REGISTER + atomic mremap, which blocks inside Linux
                    // `userfaultfd_event_wait_completion` until `Vm::connect` drains `uffd`.
                    // SAFETY: Private staging mapping unreachable by other threads.
                    let tmp = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            len as usize,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                            -1,
                            0,
                        )
                    };
                    assert_ne!(tmp, libc::MAP_FAILED);
                    #[repr(C)]
                    struct Register {
                        start: u64,
                        len: u64,
                        mode: u64,
                        ioctls: u64,
                    }
                    let mut reg = Register { start: tmp as u64, len, mode: 1, ioctls: 0 };
                    let req = (3u64 << 30)
                        | ((std::mem::size_of::<Register>() as u64) << 16)
                        | (0xaa << 8);
                    // SAFETY: Registers the freshly mapped staging subrange on our uffd.
                    assert_eq!(unsafe { libc::ioctl(uffd.as_raw_fd(), req as _, &mut reg) }, 0);
                    // SAFETY: Atomically replaces `[addr, addr + len)` inside our reservation.
                    let moved = unsafe {
                        libc::mremap(
                            tmp,
                            len as usize,
                            len as usize,
                            libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                            addr as *mut libc::c_void,
                        )
                    };
                    assert_ne!(
                        moved,
                        libc::MAP_FAILED,
                        "mremap failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
                protocol::send(&stream, &FromVmm::Mapped { id }, &[]).unwrap();
            }
            ToVmm::Ready => break,
            other => panic!("unexpected handshake message: {other:?}"),
        }
    }
    assert!(saw_lazy, "expected initial non-empty RAM handshake to include Entry::Lazy");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "handshake with UFFD_EVENT_REMAP mremap took {:?} instead of completing promptly",
        started.elapsed()
    );

    let _ = stream.shutdown(std::net::Shutdown::Both);
    // SAFETY: `base_ptr` was reserved with `ram_size` bytes by `reserve`.
    unsafe {
        let _ = libc::munmap(base_ptr.as_ptr().cast(), ram_size as usize);
    }
    drop(uffd);
    joined_within(serving, Duration::from_secs(10)).unwrap();
}

/// board 15775: `Vm::connect` must not register in `daemon.memory_backends` until after
/// `ToVmm::Ready` is sent and `Vm::run()` is about to start polling `swaps`, so a concurrent
/// `PromoteEphemeralCell` while a VMM is stalled mid-handshake fails fast with `EBUSY` instead of
/// blocking inside `pause_for_swap()` for the full `connect_deadline`.
#[test]
fn promote_during_stalled_handshake_returns_ebusy_promptly() {
    use std::time::{Duration, Instant};

    let _ = crate::logging::to_stderr();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
    // the environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///handshake-promote-ebusy");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let ps = page_size();
    let ram_size = 4 * ps;
    let dir = tempfile::tempdir().unwrap();
    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();

    let eph_path = dir.path().join("stalled-handshake-eph");
    let eph_id = runtime
        .block_on(cladefs_core::OpenCell::create_ephemeral_closed_on(
            &daemon.host,
            &eph_path,
            ram_size,
            0,
            bucket_cell::cell::Kind::Memory,
            &cladefs_core::host_cell::keeping_on(&daemon.host).unwrap(),
        ))
        .unwrap();
    let embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &eph_path, tenant.memory_arena().clone()))
        .unwrap();

    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        connect: Duration::from_secs(10),
        ..super::Limits::default()
    };

    let sock = dir.path().join("stalled-handshake.sock");
    let serving = super::serve(
        super::Listening { listener: UnixListener::bind(&sock).unwrap(), socket: sock.clone() },
        tenant.clone(),
        embedded,
        limits,
    );

    let uffd = userfaultfd();
    let base_ptr = reserve(ram_size);
    let stream = UnixStream::connect(&sock).unwrap();
    let region = GuestRegion {
        base_host_virt_addr: base_ptr.as_ptr() as u64,
        size: ram_size as usize,
        offset: 0,
        page_size: ps as usize,
        pmem_id: None,
        guest_phys_addr: None,
    };
    protocol::send(&stream, &FromVmm::Handshake { regions: vec![region] }, &[uffd.as_raw_fd()])
        .unwrap();

    // Receive initial `ToVmm::Map` and intentionally stall BEFORE replying `FromVmm::Mapped`.
    let (msg, _) = protocol::recv::<ToVmm>(&stream).unwrap();
    let ToVmm::Map { id, .. } = msg else {
        panic!("expected initial ToVmm::Map, got {msg:?}");
    };

    // Promote during stalled handshake must fail fast with EBUSY (not stall 10s in pause_for_swap).
    let started = Instant::now();
    let err = runtime
        .block_on(crate::promote::promote_on(daemon, eph_path.clone(), 0))
        .expect_err("promote during incomplete handshake must fail fast with EBUSY");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "unexpected error: {err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "promote during stalled handshake took {:?} instead of failing fast with EBUSY",
        started.elapsed()
    );

    // Complete handshake -> `Vm::run()` registers live backend -> live promote now succeeds!
    protocol::send(&stream, &FromVmm::Mapped { id }, &[]).unwrap();
    let (ready, _) = protocol::recv::<ToVmm>(&stream).unwrap();
    assert!(matches!(ready, ToVmm::Ready), "expected ToVmm::Ready, got {ready:?}");

    let promoted = runtime
        .block_on(crate::promote::promote_on(daemon, eph_path.clone(), 0))
        .expect("live promote after Ready must succeed");
    assert_eq!(promoted.cell, eph_id);
    assert!(!local_cell::host_ephemeral(&eph_path).unwrap());

    let _ = stream.shutdown(std::net::Shutdown::Both);
    // SAFETY: `base_ptr` was reserved with `ram_size` bytes by `reserve`.
    unsafe {
        let _ = libc::munmap(base_ptr.as_ptr().cast(), ram_size as usize);
    }
    drop(uffd);
    joined_within(serving, Duration::from_secs(10)).unwrap();
}

/// Board 15781: `reclaim_disk_private` on a disk node backed by a `MAP_PRIVATE` `/memfd` VMA
/// registered with `UFFD_MISSING | UFFD_WP | UFFD_MINOR` must never self-deadlock `Vm::run` in
/// kernel `D` state (`process_vm_readv` -> `do_swap_page` -> `shmem_fault` -> `handle_userfault`)
/// when `UFFDIO_WRITEPROTECT` installs `PTE_MARKER_UFFD_WP` on unpopulated/evicted `memfd` pages.
#[test]
fn reclaim_disk_private_on_unpopulated_memfd_does_not_self_deadlock() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let ram_image = pattern(0x41, (16 * ps) as usize);
    let versions = Versions::of(&ram_image, 4..8);
    let disk_path = versions.dir.path().join("reclaim-memfd-deadlock-disk");
    let disk_size = 16 * ps;
    let initial = pattern(0x5A, disk_size as usize);
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(0, &initial).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    // `disk_private_bytes = 0` forces `reclaim_disk_private` on every commit.
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 0,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "reclaim-memfd-vm", limits, versions.size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Materialize the node's `/memfd` VMA by reading page 0, then CoW-write page 2 while leaving
    // sibling pages (1, 3..15) unpopulated (and explicitly punching page 1's PTE with
    // `MADV_DONTNEED` so `UFFDIO_WRITEPROTECT` installs `PTE_MARKER_UFFD_WP` on them).
    assert_eq!(vmm.read_window(0, 0, ps), initial[..ps as usize]);
    let written = pattern(0x9C, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            written.as_ptr(),
            vmm.window_addr(0, 2 * ps) as *mut u8,
            ps as usize,
        );
        assert_eq!(
            libc::madvise(
                vmm.window_addr(0, ps) as *mut libc::c_void,
                ps as usize,
                libc::MADV_DONTNEED
            ),
            0
        );
    }

    // Commit + reclaim must complete promptly without deadlocking `Vm::run` (previously hung
    // forever in `D` state inside `process_vm_readv` -> `shmem_fault` -> `handle_userfault`).
    let commit_done = std::thread::spawn({
        let runtime = runtime.clone();
        let disk_cell = disk_cell.clone();
        move || runtime.block_on(window.commit("root", disk_cell))
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !commit_done.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "window.commit + reclaim_disk_private deadlocked on unpopulated memfd UFFD-WP pages"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(commit_done.join().unwrap(), Ok(()));

    // Re-reading pages 0, 1, 2 after reclaim must fault them back cleanly with exact contents.
    assert_eq!(vmm.read_window(0, 0, ps), initial[..ps as usize]);
    assert_eq!(vmm.read_window(0, ps, 2 * ps), initial[ps as usize..(2 * ps) as usize]);
    assert_eq!(vmm.read_window(0, 2 * ps, 3 * ps), written);

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Board 15790: when `disk_private_bytes > 0` and private DAX pages exceed the budget across
/// more than 64 nodes, a single `reclaim_disk_private` pass must reclaim past the old 64-node
/// cap (down to `target`) and preserve every committed page's contents across coalesced
/// `PAGEMAP_SCAN` verification.
#[test]
fn reclaim_disk_private_reclaims_more_than_64_nodes_in_single_commit() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let ram_image = pattern(0x41, (16 * ps) as usize);
    let versions = Versions::of(&ram_image, 4..8);
    // Probe the real `BlockDevice` leaf node size (~680 KiB at 4 KiB pages) so each of the 80
    // writes lands in a distinct `BlockDevice` node rather than offsets inside a few nodes
    // (review 842 #4943).
    let probe_path = versions.dir.path().join("reclaim-gt64-nodes-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let disk_path = versions.dir.path().join("reclaim-gt64-nodes-disk");
    let total_nodes: u64 = 80;
    let disk_size = total_nodes * nb;
    seed_disk_cell(&disk_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    // Budget = 20 pages (`target = 15` pages). Dirtying 1 page in each of 80 real nodes puts 80
    // private pages across 80 distinct nodes, requiring >= 65 nodes to be reclaimed in one pass
    // (the old `MAX_RECLAIM_NODES_PER_COMMIT = 64` cap would leave 16 private pages).
    let budget_pages: u64 = 20;
    let target_pages: u64 = budget_pages - budget_pages / 4;
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: budget_pages * ps,
        disk_private_reclaim_on_pressure: false,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "reclaim-gt64-vm", limits, versions.size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Write a distinct pattern into page 0 of every real node (80 nodes = 80 private pages).
    for node in 0..total_nodes {
        let data = pattern((node as u8).wrapping_add(1), ps as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                ps as usize,
            );
        }
    }

    // Wait past `RSS_SCAN_INTERVAL` (1s) and commit; budgeted reclaim runs incrementally on
    // `Vm::run` off the commit reply path and drains past the old 64-node cap down to `target`.
    std::thread::sleep(std::time::Duration::from_millis(1050));
    assert_eq!(runtime.block_on(window.commit("root", disk_cell.clone())), Ok(()));

    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let base = vmm.window_addr(0, 0) as u64;
    let count_private = || -> u64 {
        super::pagemap::private_runs(&pagemap, base, base + disk_size)
            .unwrap()
            .iter()
            .map(|r| (r.end - r.start) / ps)
            .sum()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while count_private() > target_pages && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let remaining_pages = count_private();
    assert!(
        remaining_pages <= target_pages,
        "expected single reclaim pass to drain below target ({target_pages} pages), still had \
         {remaining_pages} private pages"
    );

    // Every committed node must still read back with its exact data after reclaim.
    for node in [0u64, 1, 63, 64, 70, 79] {
        let expected = pattern((node as u8).wrapping_add(1), ps as usize);
        assert_eq!(vmm.read_window(0, node * nb, node * nb + ps), expected);
    }

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Board 15793: when a mapped `F_DISK` node's backing extent is compacted and freed by later
/// `BlockDevice` commits (`OpenCell::free` retires its `CachedExtent` and deletes it from
/// `local_cell`) and host memory pressure subsequently evicts its arena slab (zapping clean PTEs
/// in the `MAP_PRIVATE` `/memfd` VMA), faulting an unmodified sibling page on both the async UFFD
/// path (`ReadBackingPage`) and the sync `reclaim_disk_private` path (`fault_sync_wp`) must
/// install the authoritative page from `BlockDevice` via `UFFDIO_COPY` rather than calling
/// `bring_in` on the freed extent and killing the VM with `paging in: Errno(ENOENT)`.
#[test]
fn fault_on_evicted_retired_disk_piece_recovers_from_block_device() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let nb = 16 * ps; // 64 KiB node
    let ram_image = pattern(0x41, nb as usize);
    let versions = Versions::of(&ram_image, 4..8);
    let disk_path = versions.dir.path().join("retired-piece-evict-disk");
    // 3 nodes (48 pages); seed nodes 0..2 (32 pages) into a single extent `initial_e1`.
    // `F_DISK` sets `sparse_denom = 8`, so overwriting 29/32 pages (3..32) leaves 3/32 live
    // (`3 * 8 = 24 < 32`), triggering sparse compaction and freeing `initial_e1`.
    let disk_size = 3 * nb;
    let seeded_bytes = 2 * nb;
    let mut initial = vec![0u8; seeded_bytes as usize];
    for p in 0..(seeded_bytes / ps) {
        let start = (p * ps) as usize;
        let fill = pattern((p as u8).wrapping_add(0x11), ps as usize);
        initial[start..start + ps as usize].copy_from_slice(&fill);
    }
    let initial_e1 = seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(0, &initial).unwrap();
        blocks.flush().unwrap();
        let runs = blocks.runs(ps, ps).unwrap();
        match runs.first() {
            Some((_, Some(block_device::Contents::Extent { extent, .. }))) => {
                cladefs_core::ExtentId { cell: extent.cell, sequence: extent.sequence }
            }
            other => panic!("expected initial extent at page 1, got {other:?}"),
        }
    });

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    // Budget = 34 pages: the 29 dirty pages across nodes 0..2 stay below budget during compaction
    // commits so node 0 stays mapped with its stale `region.pieces` entry (`initial_e1`), then
    // dirtying 10 pages in node 2 pushes total private pages to 39 > 34 to exercise
    // `reclaim_disk_private`.
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 34 * ps,
        disk_private_reclaim_on_pressure: false,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "retired-piece-vm", limits, versions.size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Step 1: Read page 0 of node 0 to map node 0 (`0..nb`) as `Entry::File` backed by `initial_e1`
    // while leaving pages 1 and 2 unmodified (clean file-backed PTEs).
    assert_eq!(vmm.read_window(0, 0, ps), initial[..ps as usize]);

    // Step 2: Overwrite pages 3..32 (29/32 pages -> drops `initial_e1` below `1/8` live) and
    // commit past `DYING_KEPT` (64) so `BlockDevice` compacts `initial_e1` into a new extent and
    // frees `initial_e1` via `OpenCell::free`.
    for round in 0u8..70 {
        if round == 0 {
            for p in 3..32u64 {
                let data = pattern(0x80u8.wrapping_add(p as u8), ps as usize);
                // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        data.as_ptr(),
                        vmm.window_addr(0, p * ps) as *mut u8,
                        ps as usize,
                    );
                }
            }
        } else {
            let data = pattern(0xA0u8.wrapping_add(round), ps as usize);
            // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    vmm.window_addr(0, nb + ps) as *mut u8,
                    ps as usize,
                );
            }
        }
        assert_eq!(runtime.block_on(window.commit("root", disk_cell.clone())), Ok(()));
    }

    // Prove `initial_e1` is genuinely freed in `local_cell`, then run a durable uploaded commit
    // (`disk_cell.commit(None)`) + one follow-up commit so the uploader acknowledges the free and
    // `local_cell::State::trim_kept` drops `initial_e1` from `state.kept` too (mirroring segment
    // sealing/upload acknowledgement in production, after which `read_kept` also returns `ENOENT`).
    let mut probe = vec![0u8; ps as usize];
    let probe_res = runtime.block_on(disk_cell.read(
        initial_e1,
        0,
        &mut [cladefs_core::VolatileSliceMut::from(probe.as_mut_slice())],
    ));
    assert_eq!(
        probe_res,
        Err(cladefs_core::error::Errno::ENOENT),
        "expected initial extent {initial_e1:?} to be freed by sparse compaction"
    );
    runtime.block_on(disk_cell.commit(None)).unwrap();
    runtime.block_on(disk_cell.commit(None)).unwrap();
    assert!(
        disk_cell.local().read_kept(initial_e1, 0, &mut probe).is_err(),
        "expected {initial_e1:?} to be trimmed from local_cell kept extents after uploaded commit"
    );

    // Step 3: Simulate host memory pressure evicting every evictable arena slab (punching the
    // arena memfd hole and zapping clean PTEs for pages 1 and 2 in node 0's `MAP_PRIVATE` VMA).
    let evicted = tenant.daemon().host.cache().evict_least_used(None, |_| false);
    assert!(evicted > 0, "expected arena eviction to free cached slabs");

    // Step 4 (async UFFD path): Reading clean page 1 of node 0 faults on the retired/evicted
    // `Entry::File` piece and must recover its authoritative bytes from `BlockDevice` via
    // `ReadBackingPage` + `UFFDIO_COPY` instead of failing with `paging in: Errno(ENOENT)`.
    assert_eq!(vmm.read_window(0, ps, 2 * ps), initial[ps as usize..(2 * ps) as usize]);

    // Step 5 (sync `reclaim_disk_private` / `fault_sync_wp` path): Evict again, leave page 2
    // unpopulated, dirty 10 pages in node 2 to exceed `disk_private_bytes = 34 * ps`, wait past
    // `RSS_SCAN_INTERVAL`, and commit so `reclaim_disk_private` verifies node 0 via
    // `process_vm_readv` -> `fault_sync_wp(..., true)` and reclaims node 0 cleanly.
    let _ = tenant.daemon().host.cache().evict_least_used(None, |_| false);
    for p in 0..10u64 {
        let data = pattern(0xD0u8.wrapping_add(p as u8), ps as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, 2 * nb + p * ps) as *mut u8,
                ps as usize,
            );
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(1050));
    assert_eq!(runtime.block_on(window.commit("root", disk_cell.clone())), Ok(()));
    // Wait for incremental background reclaim to drain private pages below budget (exercising
    // `process_vm_readv` -> `fault_sync_wp(..., true)` on node 0's unpopulated retired page 2).
    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let base = vmm.window_addr(0, 0) as u64;
    let count_private = || -> u64 {
        super::pagemap::private_runs(&pagemap, base, base + disk_size)
            .unwrap()
            .iter()
            .map(|r| (r.end - r.start) / ps)
            .sum()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while count_private() > 34 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        count_private() <= 34,
        "expected background reclaim to drain below 34 pages, had {}",
        count_private()
    );

    // Step 6: Re-read unmodified pages 0, 1, 2 and overwritten page `nb + ps` to verify exact
    // data integrity after both retired-piece recovery and reclaim.
    for p in 0..3u64 {
        let start = (p * ps) as usize;
        assert_eq!(
            vmm.read_window(0, p * ps, (p + 1) * ps),
            initial[start..start + ps as usize],
            "unmodified page {p} corrupted after retired-piece recovery & reclaim"
        );
    }
    assert_eq!(
        vmm.read_window(0, nb + ps, nb + 2 * ps),
        pattern(0xA0u8.wrapping_add(69), ps as usize),
        "latest committed page mismatch"
    );

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Board 15796: when private DAX pages exceed both `disk_private_bytes` and a single per-batch
/// reclaim cap (or when early victim batches contain uncommitted modified pages), a single
/// `reclaim_disk_private` pass must loop bounded UFFD-WP batches until private RSS drains down to
/// `target` while preserving every uncommitted and committed page intact.
#[test]
fn reclaim_disk_private_drains_across_multiple_batches_in_single_commit() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let ram_image = pattern(0x52, (16 * ps) as usize);
    let versions = Versions::of(&ram_image, 4..8);
    // Probe the real `BlockDevice` leaf node size (~680 KiB at 4 KiB pages) so each write lands
    // in a distinct `BlockDevice` node and `reclaim_batch_nodes = Some(6)` genuinely exercises
    // multi-batch draining across real nodes (review 842 #4943).
    let probe_path = versions.dir.path().join("reclaim-multibatch-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let disk_path = versions.dir.path().join("reclaim-multibatch-disk");
    let total_nodes: u64 = 40;
    let disk_size = total_nodes * nb;
    seed_disk_cell(&disk_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let runtime = tenant.daemon().runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(
            tenant.daemon(),
            &disk_path,
            tenant.memory_arena().clone(),
        ))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    // Budget = 12 pages (`target = 9`), per-batch cap = 6 real nodes. With 40 dirty real nodes
    // (6 uncommitted filling batch 1 + 34 committed), draining to `<= 9` pages requires 7 batches
    // in a single reclaim pass.
    let budget_pages: u64 = 12;
    let target_pages: u64 = budget_pages - budget_pages / 4;
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: budget_pages * ps,
        disk_private_reclaim_on_pressure: false,
        reclaim_batch_nodes: Some(6),
        ..super::Limits::default()
    };
    let (backend, serving) = versions.serve_fork_limited(
        versions.version,
        "reclaim-multibatch-vm",
        limits,
        versions.size,
    );
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Write 1 page in each of 40 real nodes; commit only nodes 6..40 so nodes 0..6 (the entire
    // coldest batch!) contain uncommitted writes that `verify_reclaim_candidates` must skip
    // without stopping later batches from draining nodes 6..40 down to `<= target_pages`.
    let mut committed_runs = Vec::new();
    for node in 0..total_nodes {
        let data = pattern((node as u8).wrapping_add(3), ps as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                ps as usize,
            );
        }
        if node >= 6 {
            committed_runs.push(node * nb..node * nb + ps);
        }
    }

    std::thread::sleep(std::time::Duration::from_millis(1050));
    assert_eq!(
        runtime.block_on(window.commit_dirty_sync("root", disk_cell.clone(), committed_runs)),
        Ok(())
    );

    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let base = vmm.window_addr(0, 0) as u64;
    let count_private = || -> u64 {
        super::pagemap::private_runs(&pagemap, base, base + disk_size)
            .unwrap()
            .iter()
            .map(|r| (r.end - r.start) / ps)
            .sum()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while count_private() > target_pages && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let remaining_pages = count_private();
    assert!(
        remaining_pages <= target_pages,
        "expected multi-batch reclaim to drain below target ({target_pages} pages), still had \
         {remaining_pages} private pages"
    );

    // Uncommitted nodes 0..6 must remain untouched and resident; committed nodes 6..40 must read
    // back with exact contents after multi-batch reclaim.
    for node in [0u64, 2, 5, 6, 15, 25, 39] {
        let expected = pattern((node as u8).wrapping_add(3), ps as usize);
        assert_eq!(
            vmm.read_window(0, node * nb, node * nb + ps),
            expected,
            "node {node} corrupted after multi-batch reclaim"
        );
    }

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Board 15816 (Item 1): with default `disk_private_reclaim_on_pressure = true`,
/// `reclaim_disk_private` skips reclaiming private DAX pages while the host is unpressured (even
/// when private pages exceed `disk_private_bytes`), and proactively reclaims an idle VM down to
/// `target` as soon as host memory pressure arrives without needing another guest commit.
#[test]
fn reclaim_disk_private_waits_for_memory_pressure_and_reclaims_idle_vm() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let nb = 16 * ps;
    let ram_image = pattern(0x61, nb as usize);
    let versions = Versions::of(&ram_image, 4..8);
    let disk_path = versions.dir.path().join("reclaim-pressure-disk");
    let total_nodes: u64 = 40;
    let disk_size = total_nodes * nb;
    seed_disk_cell(&disk_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    struct ResetPressure<'a>(&'a crate::Daemon);
    impl Drop for ResetPressure<'_> {
        fn drop(&mut self) {
            crate::governor::set_pressured_for_test(self.0, false);
        }
    }
    let _reset = ResetPressure(daemon);
    crate::governor::set_pressured_for_test(daemon, false);

    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let budget_pages: u64 = 16;
    let target_pages: u64 = budget_pages - budget_pages / 4;
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: budget_pages * ps,
        disk_private_reclaim_on_pressure: true,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "reclaim-pressure-vm", limits, versions.size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    for node in 0..total_nodes {
        let data = pattern((node as u8).wrapping_add(7), ps as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                ps as usize,
            );
        }
    }

    // Wait past `RSS_SCAN_INTERVAL` and commit while unpressured: all 40 private pages must remain
    // resident (zero reclaim).
    std::thread::sleep(std::time::Duration::from_millis(1050));
    assert_eq!(runtime.block_on(window.commit("root", disk_cell.clone())), Ok(()));

    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let base = vmm.window_addr(0, 0) as u64;
    let count_private = || -> u64 {
        super::pagemap::private_runs(&pagemap, base, base + disk_size)
            .unwrap()
            .iter()
            .map(|r| (r.end - r.start) / ps)
            .sum()
    };
    assert_eq!(
        count_private(),
        total_nodes,
        "pressure-gated reclaim must not reclaim private pages while host is unpressured"
    );

    // Trigger memory pressure while the VM is idle (no further commit calls): `Vm::run` must
    // proactively reclaim clean private pages down to `<= target_pages`.
    crate::governor::set_pressured_for_test(daemon, true);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while count_private() > target_pages && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let after_pressure = count_private();
    assert!(
        after_pressure <= target_pages,
        "expected idle VM to reclaim down to <= {target_pages} pages under pressure, had \
         {after_pressure}"
    );

    // Every committed node still reads back intact.
    for node in [0u64, 15, 25, 39] {
        let expected = pattern((node as u8).wrapping_add(7), ps as usize);
        assert_eq!(vmm.read_window(0, node * nb, node * nb + ps), expected);
    }

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Board 15816 (Item 2): `reclaim_disk_private` verifies victim nodes via `BlockDevice::read_no_fill`
/// and must not allocate new `ExtentCache` slabs (`slabs.arenas_bytes()`) for the reclaimed data.
#[test]
fn reclaim_disk_private_does_not_populate_extent_cache() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let nb = 16 * ps;
    let ram_image = pattern(0x62, nb as usize);
    let versions = Versions::of(&ram_image, 4..8);
    let disk_path = versions.dir.path().join("reclaim-no-fill-disk");
    let total_nodes: u64 = 32;
    let disk_size = total_nodes * nb;
    seed_disk_cell(&disk_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 0,
        disk_private_reclaim_on_pressure: false,
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "reclaim-no-fill-vm", limits, versions.size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        versions.size,
        &[("root", disk_size)],
    ));
    let _persisted = vmm.serve_maps();

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Write full 64 KiB nodes (2 MiB total -> 2 slabs if it polluted ExtentCache).
    for node in 0..total_nodes {
        let data = pattern((node as u8).wrapping_add(11), nb as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                nb as usize,
            );
        }
    }

    let before_in_use = daemon.host.slabs().arenas_bytes_in_use();
    assert_eq!(runtime.block_on(window.commit("root", disk_cell.clone())), Ok(()));
    let after_in_use = daemon.host.slabs().arenas_bytes_in_use();

    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let base = vmm.window_addr(0, 0) as u64;
    let remaining_pages: u64 = super::pagemap::private_runs(&pagemap, base, base + disk_size)
        .unwrap()
        .iter()
        .map(|r| (r.end - r.start) / ps)
        .sum();
    assert_eq!(remaining_pages, 0, "expected all clean private pages to be reclaimed");
    // Radix-tree metadata is tiny (< 1 slab) and already in node_cache; data extents (2 MiB) must
    // NOT have been copied into ExtentCache slabs by `verify_reclaim_candidates`.
    assert!(
        after_in_use.saturating_sub(before_in_use) < cladefs_core::slabs::SLAB,
        "reclaim_disk_private populated ExtentCache slabs: before={before_in_use}, \
         after={after_in_use}"
    );

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Board 15816 (Item 3): when the VMM process exits while an `F_COMMIT_VQ` direct commit queue is
/// attached and `window.detach_disk` races ahead of memory-backend socket EOF (`Vm.gone == false`),
/// `revoke_commit_queue` must detect peer exit (`ESRCH` / `has_exited()`) cleanly rather than
/// failing `detach_disk` with `"commit queue revocation failed"`, and `detach_disk` must finish
/// dropping `Disk` and its `OpenCell` reference cleanly before returning.
#[test]
fn detach_disk_after_vmm_exit_with_commit_vq_succeeds_cleanly() {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;

    let ps = page_size();
    let nb = 16 * ps;
    let ram_size = 8 * ps;
    let ram_image = pattern(0x63, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    let disk_path = versions.dir.path().join("vq-exit-detach-disk");
    let disk_size = 2 * nb;
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(0, &pattern(0x2A, ps as usize)).unwrap();
        blocks.flush().unwrap();
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();
    let baseline_refs = std::sync::Arc::strong_count(&disk_cell);

    let (backend, serving) = versions.serve_fork_limited(
        versions.version,
        "vq-exit-detach-vm",
        super::Limits::default(),
        ram_size,
    );
    let ctl_path = versions.dir.path().join("vq-exit.ctl");
    let ctl_listener = std::os::unix::net::UnixListener::bind(&ctl_path).unwrap();

    let role = format!(
        "commit-vq-exit:{ram_size}:{disk_size}:{}:{}",
        ctl_path.display(),
        backend.display()
    );
    let mut child = child_vmm_as(&role);
    let child_pid = child.0.id();
    // Open a pidfd for the child BEFORE it exits so we can look up its memory windows.
    // SAFETY: `pidfd_open` on our live child PID.
    let child_pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child_pid, 0) };
    assert!(child_pidfd_raw >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    // SAFETY: newly created pidfd.
    let child_pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(child_pidfd_raw as i32) };

    let (mut ctl, _) = ctl_listener.accept().unwrap();
    let (_msg, fds) = protocol::recv::<ToVmm>(&ctl).unwrap();
    let held_stream_fd = fds.into_iter().next().expect("child sent dup'd memory-backend socket");
    let mut ready = [0u8; 1];
    ctl.read_exact(&mut ready).unwrap();
    assert_eq!(ready[0], b'R');

    // Attach the disk while the child's commit queue is registered and alive, then tell the child
    // to exit and wait for it to be reaped (while `held_stream_fd` keeps `Vm.gone == false`), then
    // call `detach_disk`.
    let window = tenant
        .memory_windows()
        .of(std::os::fd::AsFd::as_fd(&child_pidfd))
        .unwrap()
        .expect("child windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));
    assert!(
        std::sync::Arc::strong_count(&disk_cell) > baseline_refs,
        "attached disk must hold an OpenCell reference in Vm"
    );

    ctl.write_all(b"G").unwrap();
    let status = exited_within(&mut child, std::time::Duration::from_secs(10));
    assert!(status.success(), "child VMM exited abnormally: {status}");

    assert_eq!(
        runtime.block_on(window.detach_disk("root", disk_cell.clone())),
        Ok(()),
        "detach_disk must succeed cleanly when VMM exited with an attached commit queue"
    );
    // `Vm` must have dropped `Disk` and its `OpenCell` reference before `detach_disk` returned.
    assert_eq!(
        std::sync::Arc::strong_count(&disk_cell),
        baseline_refs,
        "detach_disk leaked an OpenCell reference after VMM exit"
    );

    drop(held_stream_fd);
    assert_eq!(
        joined_within(serving, std::time::Duration::from_secs(10)),
        Ok(()),
        "memory backend must exit cleanly without commit queue revocation error"
    );
}

/// Board 16619: direct `F_COMMIT_VQ` commits stay on the non-blocking fast path even when host
/// pressure is active and private pages exceed `disk_private_bytes`; `Vm::run` drains clean
/// private pages incrementally across multiple bounded batches and across the 2 MiB coalesced
/// verification chunk boundary while keeping uncommitted nodes intact.
#[test]
fn commit_vq_fast_path_reclaims_incrementally_across_batches_and_chunks() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let ram_size = 16 * ps;
    let ram_image = pattern(0x71, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    // Query the real `BlockDevice` leaf node size (~680 KiB = 170 pages at 4 KiB blocks), then
    // size the disk to 10 real nodes (~6.8 MiB, spanning 4 x 2 MiB `RECLAIM_VERIFY_CHUNK` pieces
    // with node 3 straddling the first 2 MiB chunk boundary).
    let probe_path = versions.dir.path().join("vq-incremental-reclaim-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let pages_per_node = nb / ps;
    let total_nodes: u64 = 10;
    let disk_size = total_nodes * nb;
    let disk_path = versions.dir.path().join("vq-incremental-reclaim-disk");
    seed_disk_cell(&disk_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    struct ResetPressure<'a>(&'a crate::Daemon);
    impl Drop for ResetPressure<'_> {
        fn drop(&mut self) {
            crate::governor::set_pressured_for_test(self.0, false);
        }
    }
    let _reset = ResetPressure(daemon);
    crate::governor::set_pressured_for_test(daemon, false);

    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    // 2 uncommitted nodes (`2 * pages_per_node`) must stay resident; budget = `3 * pages_per_node`
    // (`target = 2.25 * pages_per_node`) with `reclaim_batch_nodes = Some(2)` forces 5 incremental
    // batches on `Vm::run`.
    let uncommitted_pages = 2 * pages_per_node;
    let budget_pages: u64 = 3 * pages_per_node;
    let target_pages: u64 = budget_pages - budget_pages / 4;
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: budget_pages * ps,
        disk_private_reclaim_on_pressure: true,
        reclaim_batch_nodes: Some(2),
        ..super::Limits::default()
    };
    let (backend, serving) = versions.serve_fork_limited(
        versions.version,
        "vq-incremental-reclaim-vm",
        limits,
        ram_size,
    );
    let vmm =
        std::sync::Arc::new(FakeVmm::start_with_wp(&backend, ram_size, &[("root", disk_size)]));
    let (cq_tx, cq_rx) = std::sync::mpsc::channel();
    {
        let vmm_reader = std::sync::Arc::clone(&vmm);
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                match message {
                    ToVmm::Map { id, region, entries } => {
                        vmm_reader.apply(id, region, &entries, &fds);
                    }
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {
                        let _ = cq_tx.send(message);
                    }
                    ToVmm::Persisted { .. } | ToVmm::Ready => {}
                }
            }
        });
    }

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // Attach direct `F_COMMIT_VQ`.
    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
    let kick_fd = unsafe {
        std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC))
    };
    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
    let call_fd = unsafe {
        std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC))
    };
    let qsize: u16 = 8;
    let desc_gpa = 0u64;
    let avail_gpa = ps;
    let used_gpa = 2 * ps;
    let req_gpa = 3 * ps;
    let runs_gpa = 4 * ps;
    let resp_gpa = 5 * ps;
    let _ = vmm.read(0, 6 * ps);
    let ram = vmm.base.as_ptr();
    protocol::send(
        &vmm.stream,
        &FromVmm::AttachCommitQueue {
            id: 1,
            device: "root".into(),
            size: qsize,
            desc_table: desc_gpa,
            avail_ring: avail_gpa,
            used_ring: used_gpa,
            next_avail: 0,
            next_used: 0,
        },
        &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
    )
    .unwrap();
    assert_eq!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueAttached { id: 1 }
    );

    let write_ram = |gpa: u64, bytes: &[u8]| {
        // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ram.add(gpa as usize), bytes.len())
        };
    };
    let read_u32 = |gpa: u64| -> u32 {
        let mut b = [0u8; 4];
        // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
        unsafe { std::ptr::copy_nonoverlapping(ram.add(gpa as usize), b.as_mut_ptr(), 4) };
        u32::from_le_bytes(b)
    };
    let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&next.to_le_bytes());
        write_ram(desc_gpa + u64::from(idx) * 16, &b);
    };
    let mut avail_idx = 0u16;
    let mut submit_vq_runs = |runs: &[(u64, u64)]| {
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(
            &cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes(),
        );
        hdr[4..8].copy_from_slice(&(runs.len() as u32).to_le_bytes());
        write_ram(req_gpa, &hdr);
        let mut runs_raw = Vec::with_capacity(runs.len() * 16);
        for &(at, len) in runs {
            runs_raw.extend_from_slice(&at.to_le_bytes());
            runs_raw.extend_from_slice(&len.to_le_bytes());
        }
        write_ram(runs_gpa, &runs_raw);
        write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());
        put_desc(0, req_gpa, 8, 1, 1);
        put_desc(1, runs_gpa, runs_raw.len() as u32, 1, 2);
        put_desc(2, resp_gpa, 4, 2, 0);
        let slot = u64::from(avail_idx % qsize);
        write_ram(avail_gpa + 4 + slot * 2, &0u16.to_le_bytes());
        avail_idx = avail_idx.wrapping_add(1);
        write_ram(avail_gpa + 2, &avail_idx.to_le_bytes());
        let one = 1u64;
        // SAFETY: Writes 8-byte increment to owned `kick_fd`.
        let wrote = unsafe { libc::write(kick_fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
        assert_eq!(wrote, 8);
        let mut pfd = libc::pollfd { fd: call_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: Polls owned `call_fd`.
        let polled = unsafe { libc::poll(&mut pfd, 1, 5000) };
        assert!(polled > 0, "timed out waiting for VQ irq");
        let mut count = 0u64;
        // SAFETY: Reads 8-byte counter from owned `call_fd`.
        let read = unsafe { libc::read(call_fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8) };
        assert_eq!(read, 8);
        assert_eq!(read_u32(resp_gpa), 0, "VQ commit failed");
    };

    // Dirty all 10 real `BlockDevice` nodes (~6.8 MiB contiguous private pages), leaving nodes
    // `0` and `3` (which straddles the 2 MiB `RECLAIM_VERIFY_CHUNK` boundary!) uncommitted.
    let uncommitted = [0u64, 3];
    for node in 0..total_nodes {
        let data = pattern((node as u8).wrapping_add(0x21), nb as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                nb as usize,
            );
        }
    }
    // Commit all 8 clean nodes strictly via the `F_COMMIT_VQ` fast path (each request <= 4 MiB).
    submit_vq_runs(&[(nb, 2 * nb)]);
    submit_vq_runs(&[(4 * nb, 4 * nb)]);
    submit_vq_runs(&[(8 * nb, 2 * nb)]);

    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let base = vmm.window_addr(0, 0) as u64;
    let count_private = || -> u64 {
        super::pagemap::private_runs(&pagemap, base, base + disk_size)
            .unwrap()
            .iter()
            .map(|r| (r.end - r.start) / ps)
            .sum()
    };
    assert_eq!(count_private(), total_nodes * pages_per_node);

    // Wait past `RSS_SCAN_INTERVAL` while unpressured and send a fast-path VQ commit: still no
    // reclaim while unpressured.
    std::thread::sleep(std::time::Duration::from_millis(1050));
    submit_vq_runs(&[(nb, ps)]);
    assert_eq!(count_private(), total_nodes * pages_per_node);

    // Engage host pressure: fast-path VQ commits still return immediately, while `Vm::run`
    // incrementally drains clean nodes across batches & chunks down to `<= target_pages`.
    crate::governor::set_pressured_for_test(daemon, true);
    let t_commit = std::time::Instant::now();
    submit_vq_runs(&[(2 * nb, ps)]);
    assert!(
        t_commit.elapsed() < std::time::Duration::from_secs(1),
        "VQ fast-path commit stalled for {:?}",
        t_commit.elapsed()
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while count_private() > target_pages && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let after = count_private();
    assert!(
        (uncommitted_pages..=target_pages).contains(&after),
        "expected incremental reclaim to keep {uncommitted_pages} uncommitted pages and drain <= \
         {target_pages}, got {after}"
    );

    // Every uncommitted node and reclaimed committed node must read back exact bytes.
    for node in 0..total_nodes {
        let expected = pattern((node as u8).wrapping_add(0x21), nb as usize);
        assert_eq!(
            vmm.read_window(0, node * nb, (node + 1) * nb),
            expected,
            "node {node} corrupted after incremental coalesced reclaim (uncommitted={:?})",
            uncommitted.contains(&node)
        );
    }

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Review 842 #4936, board 16661, board 16673: (a) saturating every worker in `DiskReclaimPool`
/// must not pause or stall any disk's `F_COMMIT_VQ` commits while reclaim awaits a pool permit,
/// and (b) while disk A is deterministically held inside `verify_reclaim_candidates`, (1) a
/// disjoint same-disk `F_COMMIT_VQ` fast-path commit on disk A itself, (2) a fast `F_COMMIT_VQ`
/// commit on disk B, (3) a slow-path (> 4 MiB) `F_COMMIT_VQ` commit on disk B, and (4) an
/// `Ordered` stream `window.commit_dirty` on disk B must all complete immediately without waiting
/// for disk A's verification.
#[test]
fn reclaim_verification_and_saturated_pool_do_not_stall_unrelated_vq_commits() {
    use std::os::fd::{AsFd, AsRawFd, FromRawFd};

    let ps = page_size();
    let ram_size = 16 * ps;
    let ram_image = pattern(0x75, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    let probe_path = versions.dir.path().join("vq-overlap-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let pages_per_node = nb / ps;
    let disk_a_nodes: u64 = 6;
    let disk_a_size = disk_a_nodes * nb;
    let slow_commit_bytes: u64 = (5u64 << 20).next_multiple_of(ps);
    let disk_b_size = (slow_commit_bytes + nb).next_multiple_of(nb).max(2 * nb);
    let disk_a_path = versions.dir.path().join("vq-overlap-disk-a");
    let disk_b_path = versions.dir.path().join("vq-overlap-disk-b");
    seed_disk_cell(&disk_a_path, disk_a_size, |_blocks| {});
    seed_disk_cell(&disk_b_path, disk_b_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    struct ResetPressure<'a>(&'a crate::Daemon);
    impl Drop for ResetPressure<'_> {
        fn drop(&mut self) {
            crate::governor::set_pressured_for_test(self.0, false);
        }
    }
    let _reset = ResetPressure(daemon);
    crate::governor::set_pressured_for_test(daemon, false);

    let runtime = daemon.runtime().handle().clone();
    let disk_a_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_a_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_b_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_b_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_a_cell = disk_a_embedded.open_cell().clone();
    let disk_b_cell = disk_b_embedded.open_cell().clone();

    let budget_pages: u64 = 2 * pages_per_node;
    let target_pages: u64 = budget_pages - budget_pages / 4;
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: budget_pages * ps,
        disk_private_reclaim_on_pressure: true,
        reclaim_batch_nodes: Some(2),
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "vq-overlap-vm", limits, ram_size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        ram_size,
        &[("disk_a", disk_a_size), ("disk_b", disk_b_size)],
    ));
    let (cq_tx, cq_rx) = std::sync::mpsc::channel();
    {
        let vmm_reader = std::sync::Arc::clone(&vmm);
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                match message {
                    ToVmm::Map { id, region, entries } => {
                        vmm_reader.apply(id, region, &entries, &fds);
                    }
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {
                        let _ = cq_tx.send(message);
                    }
                    ToVmm::Persisted { .. } | ToVmm::Ready => {}
                }
            }
        });
    }

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk_a", disk_a_cell.clone())), Ok(disk_a_size));
    assert_eq!(runtime.block_on(window.disk("disk_b", disk_b_cell.clone())), Ok(disk_b_size));

    let _ = vmm.read(0, 12 * ps);
    let qsize: u16 = 8;

    struct VqClient {
        ram: *mut u8,
        kick_fd: std::os::fd::OwnedFd,
        call_fd: std::os::fd::OwnedFd,
        base_gpa: u64,
        ps: u64,
        qsize: u16,
        avail_idx: u16,
    }
    impl VqClient {
        fn attach(
            vmm: &FakeVmm,
            cq_rx: &std::sync::mpsc::Receiver<ToVmm>,
            id: u64,
            device: &str,
            base_gpa: u64,
            ps: u64,
            qsize: u16,
        ) -> Self {
            // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
            let kick_fd = unsafe {
                std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(
                    0,
                    libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
                ))
            };
            // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
            let call_fd = unsafe {
                std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(
                    0,
                    libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
                ))
            };
            protocol::send(
                &vmm.stream,
                &FromVmm::AttachCommitQueue {
                    id,
                    device: device.into(),
                    size: qsize,
                    desc_table: base_gpa,
                    avail_ring: base_gpa + ps,
                    used_ring: base_gpa + 2 * ps,
                    next_avail: 0,
                    next_used: 0,
                },
                &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
            )
            .unwrap();
            assert_eq!(
                cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
                ToVmm::CommitQueueAttached { id }
            );
            Self { ram: vmm.base.as_ptr(), kick_fd, call_fd, base_gpa, ps, qsize, avail_idx: 0 }
        }

        fn kick(&mut self, runs: &[(u64, u64)]) {
            let desc_gpa = self.base_gpa;
            let avail_gpa = self.base_gpa + self.ps;
            let req_gpa = self.base_gpa + 3 * self.ps;
            let runs_gpa = self.base_gpa + 4 * self.ps;
            let resp_gpa = self.base_gpa + 5 * self.ps;
            let write_ram = |gpa: u64, bytes: &[u8]| {
                // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        self.ram.add(gpa as usize),
                        bytes.len(),
                    );
                }
            };
            let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&addr.to_le_bytes());
                b[8..12].copy_from_slice(&len.to_le_bytes());
                b[12..14].copy_from_slice(&flags.to_le_bytes());
                b[14..16].copy_from_slice(&next.to_le_bytes());
                write_ram(desc_gpa + u64::from(idx) * 16, &b);
            };
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(
                &cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes(),
            );
            hdr[4..8].copy_from_slice(&(runs.len() as u32).to_le_bytes());
            write_ram(req_gpa, &hdr);
            let mut runs_raw = Vec::with_capacity(runs.len() * 16);
            for &(at, len) in runs {
                runs_raw.extend_from_slice(&at.to_le_bytes());
                runs_raw.extend_from_slice(&len.to_le_bytes());
            }
            write_ram(runs_gpa, &runs_raw);
            write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());
            put_desc(0, req_gpa, 8, 1, 1);
            put_desc(1, runs_gpa, runs_raw.len() as u32, 1, 2);
            put_desc(2, resp_gpa, 4, 2, 0);
            let slot = u64::from(self.avail_idx % self.qsize);
            write_ram(avail_gpa + 4 + slot * 2, &0u16.to_le_bytes());
            self.avail_idx = self.avail_idx.wrapping_add(1);
            write_ram(avail_gpa + 2, &self.avail_idx.to_le_bytes());
            let one = 1u64;
            // SAFETY: Writes 8-byte increment to owned `kick_fd`.
            let wrote =
                unsafe { libc::write(self.kick_fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
            assert_eq!(wrote, 8);
        }

        fn is_ready(&self) -> bool {
            let mut pfd =
                libc::pollfd { fd: self.call_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: Polls owned `call_fd` with zero timeout.
            unsafe { libc::poll(&mut pfd, 1, 0) > 0 }
        }

        fn wait(&self, timeout_ms: i32) {
            let resp_gpa = self.base_gpa + 5 * self.ps;
            let mut pfd =
                libc::pollfd { fd: self.call_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: Polls owned `call_fd`.
            let polled = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            assert!(polled > 0, "timed out after {timeout_ms}ms waiting for VQ irq");
            let mut count = 0u64;
            // SAFETY: Reads 8-byte counter from owned `call_fd`.
            let read =
                unsafe { libc::read(self.call_fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8) };
            assert_eq!(read, 8);
            let mut resp = [0u8; 4];
            // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.ram.add(resp_gpa as usize),
                    resp.as_mut_ptr(),
                    4,
                );
            }
            assert_eq!(u32::from_le_bytes(resp), 0, "VQ commit failed");
        }

        fn submit(&mut self, runs: &[(u64, u64)], timeout_ms: i32) {
            self.kick(runs);
            self.wait(timeout_ms);
        }
    }

    let mut vq_a = VqClient::attach(&vmm, &cq_rx, 1, "disk_a", 0, ps, qsize);
    let mut vq_b = VqClient::attach(&vmm, &cq_rx, 2, "disk_b", 6 * ps, ps, qsize);

    // Dirty 4 full nodes on `disk_a` (exceeding `budget_pages = 2 * pages_per_node`) and commit
    // them via `F_COMMIT_VQ` A; dirty 1 page on `disk_b` and commit via `F_COMMIT_VQ` B.
    for node in 0..4u64 {
        let data = pattern((node as u8).wrapping_add(0x31), nb as usize);
        // SAFETY: `FakeVmm` owns the `disk_a_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                nb as usize,
            );
        }
    }
    vq_a.submit(&[(0, 2 * nb)], 5000);
    vq_a.submit(&[(2 * nb, 2 * nb)], 5000);
    let b_initial = pattern(0x91, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_b_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            b_initial.as_ptr(),
            vmm.window_addr(1, 0) as *mut u8,
            ps as usize,
        );
    }
    vq_b.submit(&[(0, ps)], 5000);

    // Phase 1: arm a deterministic hook for `try_acquire_permit() == None`, saturate
    // `DiskReclaimPool` completely, then engage pressure and wait until `disk_a` finishes scanning,
    // enters `ReclaimState::Draining`, and actually hits the saturated permit check (never relying
    // on a wall-clock sleep that could miss a fresh cooldown; review 849 #4977). Because
    // `try_acquire_permit()` runs BEFORE pausing any commit queue, VQ commits on BOTH `disk_a` and
    // `disk_b` must still complete immediately while every reclaim worker stays held.
    let base_a = vmm.window_addr(0, 0) as u64;
    let (busy_rx, _busy_guard) = super::handler::test_hooks::on_reclaim_permit_busy(base_a);
    let sat = super::handler::test_hooks::saturate_reclaim_pool_for_test();
    crate::governor::set_pressured_for_test(daemon, true);
    busy_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("disk_a did not attempt reclaim permit acquisition under pool saturation");

    let t_sat = std::time::Instant::now();
    vq_a.submit(&[(0, ps)], 1000);
    vq_b.submit(&[(0, ps)], 1000);
    assert!(
        t_sat.elapsed() < std::time::Duration::from_millis(500),
        "saturated reclaim pool stalled F_COMMIT_VQ commits for {:?}",
        t_sat.elapsed()
    );

    // Phase 2: arm a deterministic gate inside `verify_reclaim_candidates` on `disk_a`, release
    // pool saturation, and wait until `disk_a` is actively verifying on `DiskReclaimPool`. First
    // submit a conflicting overlapping commit on `disk_a` (claiming `0..ps`, which overlaps its
    // protected prefix and must park in `deferred_reclaim_ops` rather than stalling `Vm::run`;
    // review 857 #5008). While BOTH `disk_a`'s verification AND its parked conflicting commit are
    // waiting, verify all four independent commit paths complete immediately:
    // 1. Same-disk `F_COMMIT_VQ` fast-path commit on `disk_a` at disjoint node 5 (board 16673).
    // 2. Unrelated `disk_b` fast-path `F_COMMIT_VQ` commit (review 842 #4936).
    // 3. Unrelated `disk_b` slow-path (> 4 MiB) `F_COMMIT_VQ` commit (board 16661, board 16673).
    // 4. Unrelated `disk_b` `Ordered` stream `window.commit_dirty` (board 16661).
    let (entered_rx, release_tx, _gate) =
        super::handler::test_hooks::on_reclaim_verify_entered(base_a);
    let (parked_rx, _parked_guard) = super::handler::test_hooks::on_reclaim_op_parked(base_a);
    drop(sat);
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("disk_a did not enter verify_reclaim_candidates after pool freed");

    let conflict_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let conflict_flag = std::sync::Arc::clone(&conflict_done);
    let rt_conflict = runtime.clone();
    let win_conflict = window.clone();
    let cell_a_conflict = disk_a_cell.clone();
    let conflict_thread = std::thread::spawn(move || {
        let res =
            rt_conflict.block_on(win_conflict.commit_dirty("disk_a", cell_a_conflict, vec![0..ps]));
        conflict_flag.store(true, std::sync::atomic::Ordering::Release);
        res
    });
    // Deterministically wait for `Vm::run` to receive and park the conflicting `disk_a` window
    // request before issuing unrelated `disk_b` / disjoint `disk_a` work (review 858 #5017).
    parked_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("conflicting disk_a window commit was not parked in deferred_reclaim_ops");
    assert!(
        !conflict_done.load(std::sync::atomic::Ordering::Acquire),
        "conflicting disk_a commit returned while verify_reclaim_candidates was still gated"
    );

    let a_disjoint = pattern(0x5D, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_a_size` window mapping (`5 * nb + ps <= disk_a_size`).
    unsafe {
        std::ptr::copy_nonoverlapping(
            a_disjoint.as_ptr(),
            vmm.window_addr(0, 5 * nb) as *mut u8,
            ps as usize,
        );
    }
    let t_same_disk = std::time::Instant::now();
    vq_a.submit(&[(5 * nb, ps)], 1000);
    assert!(
        t_same_disk.elapsed() < std::time::Duration::from_millis(500),
        "disjoint same-disk F_COMMIT_VQ stalled for {:?} while disk_a was verifying reclaim",
        t_same_disk.elapsed()
    );

    let b_overlap = pattern(0xA7, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_b_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            b_overlap.as_ptr(),
            vmm.window_addr(1, ps) as *mut u8,
            ps as usize,
        );
    }
    let t_overlap = std::time::Instant::now();
    vq_b.submit(&[(ps, ps)], 1000);
    assert!(
        t_overlap.elapsed() < std::time::Duration::from_millis(500),
        "unrelated disk_b F_COMMIT_VQ stalled for {:?} while disk_a was verifying reclaim",
        t_overlap.elapsed()
    );

    let b_slow_start = nb;
    let b_slow_data = pattern(0xC3, slow_commit_bytes as usize);
    // SAFETY: `FakeVmm` owns the `disk_b_size` window mapping (`b_slow_start + slow_commit_bytes <= disk_b_size`).
    unsafe {
        std::ptr::copy_nonoverlapping(
            b_slow_data.as_ptr(),
            vmm.window_addr(1, b_slow_start) as *mut u8,
            slow_commit_bytes as usize,
        );
    }
    let t_slow_vq = std::time::Instant::now();
    vq_b.submit(&[(b_slow_start, slow_commit_bytes)], 2000);
    assert!(
        t_slow_vq.elapsed() < std::time::Duration::from_millis(1500),
        "unrelated disk_b >4 MiB slow VQ commit stalled for {:?} while disk_a was verifying reclaim",
        t_slow_vq.elapsed()
    );

    // Now ALSO park a conflicting slow VQ commit on `disk_a` right behind the parked `disk_a`
    // window commit (review 858 #5012, #5017). Confirm `Vm::run` parks it deterministically,
    // unrelated `disk_b` stream work still completes immediately while BOTH are parked, and on
    // gate release the parked window commit's `pause_commit_queue` barrier completes immediately
    // without deadlocking on `vq_a`'s parked slow commit!
    vq_a.kick(&[(0, ps)]);
    parked_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("conflicting disk_a slow VQ commit was not parked in deferred_reclaim_ops");
    assert!(
        !vq_a.is_ready(),
        "conflicting disk_a slow VQ commit completed while verify_reclaim_candidates was gated"
    );

    let b_stream = pattern(0xE5, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_b_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            b_stream.as_ptr(),
            vmm.window_addr(1, 2 * ps) as *mut u8,
            ps as usize,
        );
    }
    let t_stream = std::time::Instant::now();
    runtime
        .block_on(window.commit_dirty("disk_b", disk_b_cell.clone(), vec![2 * ps..3 * ps]))
        .expect("unrelated disk_b stream Ordered commit failed");
    assert!(
        t_stream.elapsed() < std::time::Duration::from_millis(1000),
        "unrelated disk_b stream commit stalled for {:?} while disk_a was verifying reclaim",
        t_stream.elapsed()
    );
    assert!(
        !conflict_done.load(std::sync::atomic::Ordering::Acquire),
        "conflicting disk_a commit completed before reclaim verification gate was released"
    );
    assert!(
        !vq_a.is_ready(),
        "conflicting disk_a slow VQ commit completed before reclaim verification gate was released"
    );

    // Release `disk_a`'s verification gate and confirm BOTH the parked window commit (which calls
    // `pause_commit_queue` while `vq_a` has `pending_slow`; #5012) AND the parked slow VQ commit
    // complete promptly, and `disk_a` drains below `target_pages` preserving exact contents.
    let _ = release_tx.send(());
    assert_eq!(
        conflict_thread.join().unwrap(),
        Ok(()),
        "parked conflicting disk_a commit did not complete cleanly after gate release (#5012)"
    );
    vq_a.wait(5000);
    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let count_a_private = || -> u64 {
        super::pagemap::private_runs(&pagemap, base_a, base_a + disk_a_size)
            .unwrap()
            .iter()
            .map(|r| (r.end - r.start) / ps)
            .sum()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while count_a_private() > target_pages && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        count_a_private() <= target_pages,
        "expected disk_a to drain <= {target_pages} pages after gate release, got {}",
        count_a_private()
    );
    for node in 0..4u64 {
        let expected = pattern((node as u8).wrapping_add(0x31), nb as usize);
        assert_eq!(vmm.read_window(0, node * nb, (node + 1) * nb), expected);
    }
    assert_eq!(vmm.read_window(0, 5 * nb, 5 * nb + ps), a_disjoint);
    assert_eq!(vmm.read_window(1, 0, ps), b_initial);
    assert_eq!(vmm.read_window(1, ps, 2 * ps), b_overlap);
    assert_eq!(vmm.read_window(1, 2 * ps, 3 * ps), b_stream);
    assert_eq!(vmm.read_window(1, b_slow_start, b_slow_start + slow_commit_bytes), b_slow_data);

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Review 842 #4944: on a fast-path-only `F_COMMIT_VQ` disk (`commit_gen == 0`) with an
/// uncommitted low-offset prefix that fills a pass's batch cap, `execute_reclaim_batch` must
/// advance `disk.lru_gen` for skipped modified nodes so the next pass visits the unvisited clean
/// tail first instead of re-scanning the same modified prefix forever.
#[test]
fn vq_only_reclaim_advances_past_modified_prefix_across_capped_passes() {
    use std::os::fd::{AsFd, AsRawFd, FromRawFd};

    let ps = page_size();
    let ram_size = 16 * ps;
    let ram_image = pattern(0x83, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    let probe_path = versions.dir.path().join("vq-lru-tail-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let pages_per_node = nb / ps;
    let total_nodes: u64 = 8;
    let disk_size = total_nodes * nb;
    let disk_path = versions.dir.path().join("vq-lru-tail-disk");
    seed_disk_cell(&disk_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    struct ResetPressure<'a>(&'a crate::Daemon);
    impl Drop for ResetPressure<'_> {
        fn drop(&mut self) {
            crate::governor::set_pressured_for_test(self.0, false);
        }
    }
    let _reset = ResetPressure(daemon);
    crate::governor::set_pressured_for_test(daemon, false);

    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    // 4 uncommitted prefix nodes (`0..4`) fill Pass 1 (`reclaim_batch_nodes = Some(2)` *
    // `reclaim_max_batches_per_pass = Some(2)` = 4 nodes), leaving 4 clean tail nodes (`4..8`)
    // unvisited in Pass 1. Pass 2 must advance past `0..4` and reclaim `4..8`.
    let uncommitted_pages = 4 * pages_per_node;
    let budget_pages: u64 = 5 * pages_per_node;
    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: budget_pages * ps,
        disk_private_reclaim_on_pressure: true,
        reclaim_batch_nodes: Some(2),
        reclaim_max_batches_per_pass: Some(2),
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "vq-lru-tail-vm", limits, ram_size);
    let vmm =
        std::sync::Arc::new(FakeVmm::start_with_wp(&backend, ram_size, &[("root", disk_size)]));
    let (cq_tx, cq_rx) = std::sync::mpsc::channel();
    {
        let vmm_reader = std::sync::Arc::clone(&vmm);
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                match message {
                    ToVmm::Map { id, region, entries } => {
                        vmm_reader.apply(id, region, &entries, &fds);
                    }
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {
                        let _ = cq_tx.send(message);
                    }
                    ToVmm::Persisted { .. } | ToVmm::Ready => {}
                }
            }
        });
    }

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
    let kick_fd = unsafe {
        std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC))
    };
    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
    let call_fd = unsafe {
        std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC))
    };
    let qsize: u16 = 8;
    let desc_gpa = 0u64;
    let avail_gpa = ps;
    let used_gpa = 2 * ps;
    let req_gpa = 3 * ps;
    let runs_gpa = 4 * ps;
    let resp_gpa = 5 * ps;
    let _ = vmm.read(0, 6 * ps);
    let ram = vmm.base.as_ptr();
    protocol::send(
        &vmm.stream,
        &FromVmm::AttachCommitQueue {
            id: 1,
            device: "root".into(),
            size: qsize,
            desc_table: desc_gpa,
            avail_ring: avail_gpa,
            used_ring: used_gpa,
            next_avail: 0,
            next_used: 0,
        },
        &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
    )
    .unwrap();
    assert_eq!(
        cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        ToVmm::CommitQueueAttached { id: 1 }
    );

    let write_ram = |gpa: u64, bytes: &[u8]| {
        // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ram.add(gpa as usize), bytes.len());
        }
    };
    let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&next.to_le_bytes());
        write_ram(desc_gpa + u64::from(idx) * 16, &b);
    };
    let mut avail_idx = 0u16;
    let mut submit_vq = |runs: &[(u64, u64)]| {
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(
            &cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes(),
        );
        hdr[4..8].copy_from_slice(&(runs.len() as u32).to_le_bytes());
        write_ram(req_gpa, &hdr);
        let mut runs_raw = Vec::with_capacity(runs.len() * 16);
        for &(at, len) in runs {
            runs_raw.extend_from_slice(&at.to_le_bytes());
            runs_raw.extend_from_slice(&len.to_le_bytes());
        }
        write_ram(runs_gpa, &runs_raw);
        write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());
        put_desc(0, req_gpa, 8, 1, 1);
        put_desc(1, runs_gpa, runs_raw.len() as u32, 1, 2);
        put_desc(2, resp_gpa, 4, 2, 0);
        let slot = u64::from(avail_idx % qsize);
        write_ram(avail_gpa + 4 + slot * 2, &0u16.to_le_bytes());
        avail_idx = avail_idx.wrapping_add(1);
        write_ram(avail_gpa + 2, &avail_idx.to_le_bytes());
        let one = 1u64;
        // SAFETY: Writes 8-byte increment to owned `kick_fd`.
        let wrote = unsafe { libc::write(kick_fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
        assert_eq!(wrote, 8);
        let mut pfd = libc::pollfd { fd: call_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: Polls owned `call_fd`.
        let polled = unsafe { libc::poll(&mut pfd, 1, 5000) };
        assert!(polled > 0, "timed out waiting for VQ irq");
        let mut count = 0u64;
        // SAFETY: Reads 8-byte counter from owned `call_fd`.
        let read = unsafe { libc::read(call_fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8) };
        assert_eq!(read, 8);
        let mut resp = [0u8; 4];
        // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
        unsafe { std::ptr::copy_nonoverlapping(ram.add(resp_gpa as usize), resp.as_mut_ptr(), 4) };
        assert_eq!(u32::from_le_bytes(resp), 0, "VQ commit failed");
    };

    for node in 0..total_nodes {
        let data = pattern((node as u8).wrapping_add(0x41), nb as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                nb as usize,
            );
        }
    }
    // Commit ONLY tail nodes `4..8` strictly via `F_COMMIT_VQ` fast path (`commit_gen` stays 0).
    submit_vq(&[(4 * nb, 2 * nb)]);
    submit_vq(&[(6 * nb, 2 * nb)]);

    std::thread::sleep(std::time::Duration::from_millis(1050));
    crate::governor::set_pressured_for_test(daemon, true);

    let pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    let base = vmm.window_addr(0, 0) as u64;
    let count_private = || -> u64 {
        super::pagemap::private_runs(&pagemap, base, base + disk_size)
            .unwrap()
            .iter()
            .map(|r| (r.end - r.start) / ps)
            .sum()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
    while count_private() > uncommitted_pages && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let after = count_private();
    assert_eq!(
        after, uncommitted_pages,
        "expected Pass 2 to advance past modified prefix 0..4 and reclaim all 4 clean tail nodes \
         4..8 (leaving {uncommitted_pages} pages), got {after}"
    );
    for node in 0..total_nodes {
        let expected = pattern((node as u8).wrapping_add(0x41), nb as usize);
        assert_eq!(
            vmm.read_window(0, node * nb, (node + 1) * nb),
            expected,
            "node {node} corrupted after cross-pass VQ-only reclaim"
        );
    }

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Board 16673 + review 857 (#5010) + review 858 (#5019): deterministically gates
/// `flush_queued_batch` on `CommitWorker` to prove (a) a discard-only `Ordered` commit and a
/// >4 MiB multi-chunk `Ordered` commit both reply immediately while background writeback is held
/// at the gate, while cold faults on lazy discarded ranges observe zeros via
/// `effective_pending_discards`, (b) a discard+write `Ordered` commit also replies immediately
/// while gated and exposes exact discard/write visibility, and (c) mutating guest memory after
/// the >4 MiB async commit returns (without ever issuing a later full `window.commit` snapshot)
/// still persists the exact snapshotted `large_payload` across detach and reopen.
#[test]
fn ordered_commit_with_discards_and_large_writes_stay_async_and_preserve_visibility() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let ram_size = 8 * ps;
    let ram_image = pattern(0x61, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    let probe_path = versions.dir.path().join("async-discard-large-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let large_start = 2 * nb;
    let large_len: u64 = (5u64 << 20).next_multiple_of(ps);
    let disk_size = (large_start + large_len).next_multiple_of(nb);
    let disk_path = versions.dir.path().join("async-discard-large-disk");
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        // Pre-populate nodes 0 and 1 with non-zero data so a lazy cold fault after discard would
        // expose stale data if `effective_pending_discards` missed an unflushed async discard.
        blocks.write(0, &pattern(0xDD, (2 * nb) as usize)).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();
    let cell_key = std::sync::Arc::as_ptr(&disk_cell) as usize;

    // Cap window mappings to 1 so lazy disk nodes materialize anonymously into their `Entry::Lazy`
    // UFFD-registered VMA (exercising `materialize_disk_node` discard overlay (#5006/#5010)).
    let limits = super::Limits {
        mappings: super::Budget { memory: 64, windows: 1 },
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "async-discard-large-vm", limits, ram_size);
    let vmm =
        std::sync::Arc::new(FakeVmm::start_with_wp(&backend, ram_size, &[("root", disk_size)]));
    {
        let vmm_reader = std::sync::Arc::clone(&vmm);
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                if let ToVmm::Map { id, region, entries } = message {
                    vmm_reader.apply(id, region, &entries, &fds);
                }
            }
        });
    }

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));

    // (a) Gate `flush_queued_batch` deterministically, issue a discard-only `Ordered` commit on
    //     lazy node 0, verify the commit replies immediately while writeback is gated, verify a
    //     cold fault on lazy node 0 reads zeros BEFORE writeback runs, and verify a >4 MiB
    //     multi-chunk `Ordered` commit ALSO replies immediately while the same gate is still held
    //     (review 857 #5010).
    runtime.block_on(window.discard("root", disk_cell.clone(), 0, nb)).unwrap();
    let (flush1_entered, flush1_release, _gate1) =
        super::handler::test_hooks::on_disk_flush_batch(cell_key);
    let t_discard_commit = std::time::Instant::now();
    runtime.block_on(window.commit_dirty("root", disk_cell.clone(), Vec::new())).unwrap();
    assert!(
        t_discard_commit.elapsed() < std::time::Duration::from_secs(2),
        "discard-only Ordered commit blocked for {:?} while flush worker was gated",
        t_discard_commit.elapsed()
    );
    flush1_entered
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("CommitWorker did not enter gated flush_queued_batch for discard-only commit");
    assert_eq!(
        vmm.read_window(0, 0, nb),
        vec![0u8; nb as usize],
        "cold read on lazy discarded node 0 while async flush is gated must see zeros"
    );

    let large_payload = pattern(0xB4, large_len as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping (`large_start + large_len <= disk_size`).
    unsafe {
        std::ptr::copy_nonoverlapping(
            large_payload.as_ptr(),
            vmm.window_addr(0, large_start) as *mut u8,
            large_len as usize,
        );
    }
    let t_large_commit = std::time::Instant::now();
    runtime
        .block_on(window.commit_dirty(
            "root",
            disk_cell.clone(),
            vec![large_start..large_start + large_len],
        ))
        .unwrap();
    assert!(
        t_large_commit.elapsed() < std::time::Duration::from_secs(2),
        ">4 MiB Ordered commit blocked for {:?} while flush worker was gated",
        t_large_commit.elapsed()
    );
    // Overwrite the first page of `large_start` with uncommitted bytes BEFORE releasing writeback
    // and never call a later full `window.commit` snapshot, proving the reopened `BlockDevice`
    // holds strictly what the >4 MiB async commit snapshotted and enqueued (review 858 #5019).
    let uncommitted_overwrite = pattern(0x99, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            uncommitted_overwrite.as_ptr(),
            vmm.window_addr(0, large_start) as *mut u8,
            ps as usize,
        );
    }
    let _ = flush1_release.send(());

    // (b) Discard node 1, overwrite page 1 inside node 1, gate writeback again, and verify the
    //     discard+write `Ordered` commit replies immediately while gated with exact visibility.
    runtime.block_on(window.discard("root", disk_cell.clone(), nb, nb)).unwrap();
    let rewritten = pattern(0x7A, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            rewritten.as_ptr(),
            vmm.window_addr(0, nb + ps) as *mut u8,
            ps as usize,
        );
    }
    let (flush2_entered, flush2_release, _gate2) =
        super::handler::test_hooks::on_disk_flush_batch(cell_key);
    let t_discard_write = std::time::Instant::now();
    runtime
        .block_on(window.commit_dirty("root", disk_cell.clone(), vec![nb + ps..nb + 2 * ps]))
        .unwrap();
    assert!(
        t_discard_write.elapsed() < std::time::Duration::from_secs(2),
        "discard+write Ordered commit blocked for {:?} while flush worker was gated",
        t_discard_write.elapsed()
    );
    flush2_entered
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("CommitWorker did not enter gated flush_queued_batch for discard+write commit");
    assert_eq!(vmm.read_window(0, nb, nb + ps), vec![0u8; ps as usize]);
    assert_eq!(vmm.read_window(0, nb + ps, nb + 2 * ps), rewritten);
    let _ = flush2_release.send(());

    // Detach drains `CommitWorker` (without snapshotting guest memory) so every async discard and
    // multi-chunk write lands durably.
    runtime.block_on(window.detach_disk("root", disk_cell.clone())).unwrap();
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();

    // Reopen `BlockDevice` directly from `disk_embedded` and verify durable persistence.
    let reopened = super::handler::open_blocks(&disk_embedded).unwrap();
    let mut node0 = vec![0xFFu8; nb as usize];
    reopened.read(0, &mut node0).unwrap();
    assert_eq!(node0, vec![0u8; nb as usize]);
    let mut node1_p0 = vec![0xFFu8; ps as usize];
    let mut node1_p1 = vec![0xFFu8; ps as usize];
    let mut node1_p2 = vec![0xFFu8; ps as usize];
    reopened.read(nb, &mut node1_p0).unwrap();
    reopened.read(nb + ps, &mut node1_p1).unwrap();
    reopened.read(nb + 2 * ps, &mut node1_p2).unwrap();
    assert_eq!(node1_p0, vec![0u8; ps as usize]);
    assert_eq!(node1_p1, rewritten);
    assert_eq!(node1_p2, vec![0u8; ps as usize]);
    let mut persisted_large = vec![0u8; large_len as usize];
    reopened.read(large_start, &mut persisted_large).unwrap();
    assert_eq!(persisted_large, large_payload);
}

/// Review 857 #5004 + review 858 #5016: proves that a nested missing backing-page fault
/// (`install_backing_page_sync`) triggered during chunk 2 of a >4 MiB streamed `Ordered` commit
/// AFTER `pagemap::private_runs` selected the page AND AFTER chunk 1 already staged into
/// `FlushState::unflushed_group` completes without deadlocking on `unflushed_group`.
#[test]
fn streamed_large_commit_handles_nested_backing_page_fault_without_deadlock() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let ram_size = 8 * ps;
    let ram_image = pattern(0x63, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    let probe_path = versions.dir.path().join("nested-fault-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let large_start = 0u64;
    let large_len: u64 = (5u64 << 20).next_multiple_of(ps);
    let retired_off = (large_start + large_len).next_multiple_of(nb);
    let disk_size = retired_off + nb;
    let disk_path = versions.dir.path().join("nested-fault-disk");
    seed_disk_cell(&disk_path, disk_size, |blocks| {
        blocks.write(retired_off, &pattern(0xEE, ps as usize)).unwrap();
    });

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();
    let cell_key = std::sync::Arc::as_ptr(&disk_cell) as usize;

    // Cap window mappings to 1 so `retired_off` materializes anonymously inside its `Entry::Lazy`
    // UFFD-registered VMA (where `MADV_DONTNEED` triggers a missing fault ->
    // `install_backing_page_sync`).
    let limits = super::Limits {
        mappings: super::Budget { memory: 64, windows: 1 },
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "nested-fault-vm", limits, ram_size);
    let vmm =
        std::sync::Arc::new(FakeVmm::start_with_wp(&backend, ram_size, &[("root", disk_size)]));
    {
        let vmm_reader = std::sync::Arc::clone(&vmm);
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                if let ToVmm::Map { id, region, entries } = message {
                    vmm_reader.apply(id, region, &entries, &fds);
                }
            }
        });
    }

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("root", disk_cell.clone())), Ok(disk_size));
    let base = vmm.window_addr(0, 0) as u64;

    // Materialize `retired_off`, overwrite it with `retired_updated`, and commit it synchronously
    // so `retired_off` stays present as a private page (surviving `pagemap::private_runs`) while
    // `BlockDevice` holds `retired_updated`.
    assert_eq!(vmm.read_window(0, retired_off, retired_off + ps), pattern(0xEE, ps as usize));
    let retired_updated = pattern(0x4C, ps as usize);
    let large_payload = pattern(0xB7, large_len as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            retired_updated.as_ptr(),
            vmm.window_addr(0, retired_off) as *mut u8,
            ps as usize,
        );
        std::ptr::copy_nonoverlapping(
            large_payload.as_ptr(),
            vmm.window_addr(0, large_start) as *mut u8,
            large_len as usize,
        );
    }
    runtime
        .block_on(window.commit_dirty_sync(
            "root",
            disk_cell.clone(),
            vec![retired_off..retired_off + ps],
        ))
        .unwrap();

    // Arm deterministic hooks:
    // 1. `stage_done_rx` fires once chunk 0 has staged into `FlushState::unflushed_group`.
    // 2. `copy_entered_rx` pauses chunk 1's `read_runs_snapshot` (which contains `retired_off`
    //    because `retired_off` was present during `pagemap::private_runs`) right BEFORE
    //    `process_vm_readv` reads it.
    // 3. `backing_fault_rx` fires inside `install_backing_page_sync` for `retired_off` and reports
    //    whether `unflushed_group` was populated with chunk 0 at that exact instant.
    let (stage_done_rx, _stage_guard) =
        super::handler::test_hooks::on_disk_unflushed_group_staged(cell_key);
    let (copy_entered_rx, copy_release_tx, _copy_guard) =
        super::handler::test_hooks::on_disk_copy_snapshot(base, retired_off);
    let (backing_fault_rx, _backing_guard) =
        super::handler::test_hooks::on_backing_page_sync(base, retired_off);

    let rt_nested = runtime.clone();
    let win_nested = window.clone();
    let cell_nested = disk_cell.clone();
    let (nested_tx, nested_rx) = std::sync::mpsc::channel();
    let nested_thread = std::thread::spawn(move || {
        let res = rt_nested.block_on(win_nested.commit_dirty(
            "root",
            cell_nested,
            vec![large_start..large_start + large_len, retired_off..retired_off + ps],
        ));
        let _ = nested_tx.send(res);
    });

    stage_done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("chunk 0 did not stage into unflushed_group");
    copy_entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("chunk 1 did not enter read_runs_snapshot with retired_off selected");

    // Evict cache and `MADV_DONTNEED` `retired_off` AFTER `pagemap::private_runs` selected it and
    // AFTER chunk 0 is staged in `unflushed_group`, then release chunk 1 so `process_vm_readv`
    // triggers a genuine nested `install_backing_page_sync` fault!
    daemon.host.cache().evict_least_used(None, |_| false);
    // SAFETY: `retired_off` is page-aligned inside `FakeVmm`'s owned window mapping.
    let madv = unsafe {
        libc::madvise(
            vmm.window_addr(0, retired_off) as *mut libc::c_void,
            ps as usize,
            libc::MADV_DONTNEED,
        )
    };
    assert_eq!(madv, 0, "MADV_DONTNEED on retired_off failed");
    let _ = copy_release_tx.send(());

    let had_staged_prefix = backing_fault_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("chunk 1 did not trigger install_backing_page_sync on retired_off (#5016)");
    assert!(
        had_staged_prefix,
        "expected chunk 0 to be staged in unflushed_group when install_backing_page_sync ran"
    );
    let nested_res = nested_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("streamed >4 MiB commit deadlocked on nested same-disk backing page fault (#5004)");
    nested_thread.join().unwrap();
    assert_eq!(nested_res, Ok(()));
    assert_eq!(vmm.read_window(0, retired_off, retired_off + ps), retired_updated);

    runtime.block_on(window.detach_disk("root", disk_cell.clone())).unwrap();
    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();

    let reopened = super::handler::open_blocks(&disk_embedded).unwrap();
    let mut persisted_large = vec![0u8; large_len as usize];
    reopened.read(large_start, &mut persisted_large).unwrap();
    assert_eq!(persisted_large, large_payload);
    let mut persisted_retired = vec![0u8; ps as usize];
    reopened.read(retired_off, &mut persisted_retired).unwrap();
    assert_eq!(persisted_retired, retired_updated);
}

/// Review 858 #5013: proves that when `Vm::run` replays a parked conflicting `Commit` followed by
/// a parked `DetachDisk` in `deferred_reclaim_ops`, `serve_window` never coalesces a newer live
/// `Commit` from `self.windows` across the parked `DetachDisk`.
#[test]
fn reclaim_deferred_window_commit_does_not_coalesce_across_parked_detach() {
    use std::os::fd::AsFd;

    let ps = page_size();
    let ram_size = 8 * ps;
    let ram_image = pattern(0x45, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    let probe_path = versions.dir.path().join("reclaim-coalesce-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let pages_per_node = nb / ps;
    let disk_size = 4 * nb;
    let disk_path = versions.dir.path().join("reclaim-coalesce-disk");
    seed_disk_cell(&disk_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    struct ResetPressure<'a>(&'a crate::Daemon);
    impl Drop for ResetPressure<'_> {
        fn drop(&mut self) {
            crate::governor::set_pressured_for_test(self.0, false);
        }
    }
    let _reset = ResetPressure(daemon);
    crate::governor::set_pressured_for_test(daemon, false);

    let runtime = daemon.runtime().handle().clone();
    let disk_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_cell = disk_embedded.open_cell().clone();

    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 2 * pages_per_node * ps,
        disk_private_reclaim_on_pressure: true,
        reclaim_batch_nodes: Some(2),
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "reclaim-coalesce-vm", limits, ram_size);
    let vmm =
        std::sync::Arc::new(FakeVmm::start_with_wp(&backend, ram_size, &[("disk_a", disk_size)]));

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    let (commit2_tx, commit2_rx) = std::sync::mpsc::channel();
    let inject_commit2 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let vmm_reader = std::sync::Arc::clone(&vmm);
        let inject_flag = std::sync::Arc::clone(&inject_commit2);
        let win_inject = window.clone();
        let cell_inject = disk_cell.clone();
        let rt_inject = runtime.clone();
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                if let ToVmm::Map { id, region, entries } = message {
                    // When `finish_active_reclaim` remaps reclaimed nodes back to `Entry::Lazy`
                    // (AFTER `self.active_reclaim` was taken and BEFORE `Vm::run` pops `Commit1`
                    // from `deferred_reclaim_ops`), enqueue `Commit2` synchronously into
                    // `self.windows` before sending `FromVmm::Mapped` so `Commit2` is guaranteed
                    // to be in the live channel when `serve_window(Commit1)` runs (#5013).
                    if region == 1 && inject_flag.swap(false, std::sync::atomic::Ordering::AcqRel) {
                        let win_move = win_inject.clone();
                        let cell_move = cell_inject.clone();
                        let mut fut = Box::pin(async move {
                            win_move.commit_dirty("disk_a", cell_move, vec![0..ps]).await
                        });
                        let waker = std::task::Waker::noop();
                        let mut cx = std::task::Context::from_waker(waker);
                        assert!(
                            std::future::Future::poll(fut.as_mut(), &mut cx).is_pending(),
                            "Commit2 completed before reclaim remap reply"
                        );
                        let tx = commit2_tx.clone();
                        rt_inject.spawn(async move {
                            let _ = tx.send(fut.await);
                        });
                    }
                    vmm_reader.apply(id, region, &entries, &fds);
                }
            }
        });
    }

    assert_eq!(runtime.block_on(window.disk("disk_a", disk_cell.clone())), Ok(disk_size));
    for node in 0..4u64 {
        let data = pattern((node as u8).wrapping_add(0x21), nb as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                nb as usize,
            );
        }
    }
    runtime
        .block_on(window.commit_dirty_sync("disk_a", disk_cell.clone(), vec![0..4 * nb]))
        .unwrap();

    let base_a = vmm.window_addr(0, 0) as u64;
    let (entered_rx, release_tx, _gate) =
        super::handler::test_hooks::on_reclaim_verify_entered(base_a);
    let (parked_rx, _parked_guard) = super::handler::test_hooks::on_reclaim_op_parked(base_a);
    crate::governor::set_pressured_for_test(daemon, true);
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("disk_a did not enter verify_reclaim_candidates");

    // Park `Commit1` then `DetachDisk` on `disk_a` deterministically in FIFO order.
    let (c1_tx, c1_rx) = std::sync::mpsc::channel();
    {
        let rt = runtime.clone();
        let win = window.clone();
        let cell = disk_cell.clone();
        std::thread::spawn(move || {
            let _ = c1_tx.send(rt.block_on(win.commit_dirty("disk_a", cell, vec![0..ps])));
        });
    }
    parked_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("Commit1 was not parked in deferred_reclaim_ops");

    let (detach_tx, detach_rx) = std::sync::mpsc::channel();
    {
        let rt = runtime.clone();
        let win = window.clone();
        let cell = disk_cell.clone();
        std::thread::spawn(move || {
            let _ = detach_tx.send(rt.block_on(win.detach_disk("disk_a", cell)));
        });
    }
    parked_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("DetachDisk was not parked behind Commit1 in deferred_reclaim_ops");

    // Arm live `Commit2` injection during `finish_active_reclaim`'s `Entry::Lazy` map RPC, then
    // release verification.
    inject_commit2.store(true, std::sync::atomic::Ordering::Release);
    let _ = release_tx.send(());

    assert_eq!(c1_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), Ok(()));
    assert_eq!(detach_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), Ok(()));
    assert_eq!(
        commit2_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        Err(cladefs_core::Errno::EINVAL),
        "live Commit2 coalesced past parked DetachDisk instead of failing on detached disk (#5013)"
    );

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();
}

/// Review 864 #5069: when a device-wide window barrier (`Discard` or `DetachDisk`) is parked in
/// `deferred_reclaim_ops` behind an active reclaim verification on that disk, `VqDiskFastPath`'s
/// `barrier_parked` flag must force subsequent same-disk VQ commits—even on completely unprotected
/// byte ranges—onto `Plan::Slow` so they cannot overtake the parked barrier via `Plan::Fast`.
#[test]
fn reclaim_parked_device_barrier_blocks_fast_vq_bypass() {
    use std::os::fd::{AsFd, AsRawFd, FromRawFd};

    let ps = page_size();
    let ram_size = 16 * ps;
    let ram_image = pattern(0x47, ram_size as usize);
    let versions = Versions::of(&ram_image, 0..0);
    let probe_path = versions.dir.path().join("reclaim-barrier-probe");
    let nb =
        seed_disk_cell(&probe_path, 1024 * ps, |blocks| blocks.node_bytes().next_multiple_of(ps));
    let pages_per_node = nb / ps;
    let disk_size = 6 * nb;
    let disk_a_path = versions.dir.path().join("reclaim-barrier-disk-a");
    let disk_b_path = versions.dir.path().join("reclaim-barrier-disk-b");
    seed_disk_cell(&disk_a_path, disk_size, |_blocks| {});
    seed_disk_cell(&disk_b_path, disk_size, |_blocks| {});

    let tenant = default_tenant().unwrap();
    let daemon = tenant.daemon();
    struct ResetPressure<'a>(&'a crate::Daemon);
    impl Drop for ResetPressure<'_> {
        fn drop(&mut self) {
            crate::governor::set_pressured_for_test(self.0, false);
        }
    }
    let _reset = ResetPressure(daemon);
    crate::governor::set_pressured_for_test(daemon, false);

    let runtime = daemon.runtime().handle().clone();
    let disk_a_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_a_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_b_embedded = runtime
        .block_on(crate::embedded::embed_at(daemon, &disk_b_path, tenant.memory_arena().clone()))
        .unwrap();
    let disk_a_cell = disk_a_embedded.open_cell().clone();
    let disk_b_cell = disk_b_embedded.open_cell().clone();

    let limits = super::Limits {
        persist: PERSIST_DEADLINE,
        disk_private_bytes: 2 * pages_per_node * ps,
        disk_private_reclaim_on_pressure: true,
        reclaim_batch_nodes: Some(2),
        ..super::Limits::default()
    };
    let (backend, serving) =
        versions.serve_fork_limited(versions.version, "reclaim-barrier-vm", limits, ram_size);
    let vmm = std::sync::Arc::new(FakeVmm::start_with_wp(
        &backend,
        ram_size,
        &[("disk_a", disk_size), ("disk_b", disk_size)],
    ));
    let (cq_tx, cq_rx) = std::sync::mpsc::channel();
    {
        let vmm_reader = std::sync::Arc::clone(&vmm);
        std::thread::spawn(move || {
            while let Ok((message, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                match message {
                    ToVmm::Map { id, region, entries } => {
                        vmm_reader.apply(id, region, &entries, &fds);
                    }
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {
                        let _ = cq_tx.send(message);
                    }
                    ToVmm::Persisted { .. } | ToVmm::Ready => {}
                }
            }
        });
    }

    let window = tenant.memory_windows().of(own_pidfd().as_fd()).unwrap().expect("its windows");
    assert_eq!(runtime.block_on(window.disk("disk_a", disk_a_cell.clone())), Ok(disk_size));
    assert_eq!(runtime.block_on(window.disk("disk_b", disk_b_cell.clone())), Ok(disk_size));
    let _ = vmm.read(0, 12 * ps);

    struct VqClient {
        ram: *mut u8,
        kick_fd: std::os::fd::OwnedFd,
        call_fd: std::os::fd::OwnedFd,
        base_gpa: u64,
        ps: u64,
        qsize: u16,
        avail_idx: u16,
    }
    impl VqClient {
        fn attach(
            vmm: &FakeVmm,
            cq_rx: &std::sync::mpsc::Receiver<ToVmm>,
            id: u64,
            device: &str,
            base_gpa: u64,
            ps: u64,
            qsize: u16,
        ) -> Self {
            // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
            let kick_fd = unsafe {
                std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(
                    0,
                    libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
                ))
            };
            // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` returns a new owned fd.
            let call_fd = unsafe {
                std::os::fd::OwnedFd::from_raw_fd(libc::eventfd(
                    0,
                    libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
                ))
            };
            protocol::send(
                &vmm.stream,
                &FromVmm::AttachCommitQueue {
                    id,
                    device: device.into(),
                    size: qsize,
                    desc_table: base_gpa,
                    avail_ring: base_gpa + ps,
                    used_ring: base_gpa + 2 * ps,
                    next_avail: 0,
                    next_used: 0,
                },
                &[kick_fd.as_raw_fd(), call_fd.as_raw_fd()],
            )
            .unwrap();
            assert_eq!(
                cq_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
                ToVmm::CommitQueueAttached { id }
            );
            Self { ram: vmm.base.as_ptr(), kick_fd, call_fd, base_gpa, ps, qsize, avail_idx: 0 }
        }

        fn kick(&mut self, runs: &[(u64, u64)]) {
            let desc_gpa = self.base_gpa;
            let avail_gpa = self.base_gpa + self.ps;
            let req_gpa = self.base_gpa + 3 * self.ps;
            let runs_gpa = self.base_gpa + 4 * self.ps;
            let resp_gpa = self.base_gpa + 5 * self.ps;
            let write_ram = |gpa: u64, bytes: &[u8]| {
                // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        self.ram.add(gpa as usize),
                        bytes.len(),
                    );
                }
            };
            let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&addr.to_le_bytes());
                b[8..12].copy_from_slice(&len.to_le_bytes());
                b[12..14].copy_from_slice(&flags.to_le_bytes());
                b[14..16].copy_from_slice(&next.to_le_bytes());
                write_ram(desc_gpa + u64::from(idx) * 16, &b);
            };
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(
                &cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes(),
            );
            hdr[4..8].copy_from_slice(&(runs.len() as u32).to_le_bytes());
            write_ram(req_gpa, &hdr);
            let mut runs_raw = Vec::with_capacity(runs.len() * 16);
            for &(at, len) in runs {
                runs_raw.extend_from_slice(&at.to_le_bytes());
                runs_raw.extend_from_slice(&len.to_le_bytes());
            }
            write_ram(runs_gpa, &runs_raw);
            write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());
            put_desc(0, req_gpa, 8, 1, 1);
            put_desc(1, runs_gpa, runs_raw.len() as u32, 1, 2);
            put_desc(2, resp_gpa, 4, 2, 0);
            let slot = u64::from(self.avail_idx % self.qsize);
            write_ram(avail_gpa + 4 + slot * 2, &0u16.to_le_bytes());
            self.avail_idx = self.avail_idx.wrapping_add(1);
            write_ram(avail_gpa + 2, &self.avail_idx.to_le_bytes());
            let one = 1u64;
            // SAFETY: Writes 8-byte increment to owned `kick_fd`.
            let wrote =
                unsafe { libc::write(self.kick_fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
            assert_eq!(wrote, 8);
        }

        fn is_ready(&self) -> bool {
            let mut pfd =
                libc::pollfd { fd: self.call_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: Polls owned `call_fd` with zero timeout.
            unsafe { libc::poll(&mut pfd, 1, 0) > 0 }
        }

        fn wait_status(&self, timeout_ms: i32) -> u32 {
            let resp_gpa = self.base_gpa + 5 * self.ps;
            let mut pfd =
                libc::pollfd { fd: self.call_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: Polls owned `call_fd`.
            let polled = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            assert!(polled > 0, "timed out after {timeout_ms}ms waiting for VQ irq");
            let mut count = 0u64;
            // SAFETY: Reads 8-byte counter from owned `call_fd`.
            let read =
                unsafe { libc::read(self.call_fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8) };
            assert_eq!(read, 8);
            let mut resp = [0u8; 4];
            // SAFETY: `FakeVmm` owns guest RAM mapping `[0, ram_size)`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.ram.add(resp_gpa as usize),
                    resp.as_mut_ptr(),
                    4,
                );
            }
            u32::from_le_bytes(resp)
        }
    }

    let mut vq_a = VqClient::attach(&vmm, &cq_rx, 1, "disk_a", 0, ps, 8);
    let mut vq_b = VqClient::attach(&vmm, &cq_rx, 2, "disk_b", 6 * ps, ps, 8);

    // Case 1 (`disk_a`): parked `Discard` blocks a same-disk VQ commit on unprotected node 5 from
    // overtaking via `Plan::Fast`; after release, `Discard` runs first (leaving node 5 zeroed) and
    // `fp.barrier_parked` clears so subsequent fast VQ commits persist normally.
    for node in 0..4u64 {
        let data = pattern((node as u8).wrapping_add(0x21), nb as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(0, node * nb) as *mut u8,
                nb as usize,
            );
        }
    }
    runtime
        .block_on(window.commit_dirty_sync("disk_a", disk_a_cell.clone(), vec![0..4 * nb]))
        .unwrap();

    let base_a = vmm.window_addr(0, 0) as u64;
    let (entered_a, release_a, _gate_a) =
        super::handler::test_hooks::on_reclaim_verify_entered(base_a);
    let (parked_a, _parked_guard_a) = super::handler::test_hooks::on_reclaim_op_parked(base_a);
    crate::governor::set_pressured_for_test(daemon, true);
    entered_a
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("disk_a did not enter verify_reclaim_candidates");

    // Materialize unprotected node 5 with uncommitted data BEFORE parking `Discard`.
    let node5_stale = pattern(0x5D, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            node5_stale.as_ptr(),
            vmm.window_addr(0, 5 * nb) as *mut u8,
            ps as usize,
        );
    }

    let (discard_tx, discard_rx) = std::sync::mpsc::channel();
    {
        let rt = runtime.clone();
        let win = window.clone();
        let cell = disk_a_cell.clone();
        std::thread::spawn(move || {
            let _ = discard_tx.send(rt.block_on(win.discard("disk_a", cell, 5 * nb, ps)));
        });
    }
    parked_a
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("Discard on disk_a was not parked in deferred_reclaim_ops");

    // Kick VQ commit on unprotected node 5: must route to `Plan::Slow` and park behind `Discard`!
    vq_a.kick(&[(5 * nb, ps)]);
    parked_a
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("VQ commit on unprotected node 5 bypassed parked Discard via Plan::Fast (#5069)");
    assert!(
        !vq_a.is_ready(),
        "VQ commit completed while parked Discard and reclaim verification were still gated"
    );

    crate::governor::set_pressured_for_test(daemon, false);
    let _ = release_a.send(());
    assert_eq!(discard_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), Ok(()));
    assert_eq!(vq_a.wait_status(5000), 0);

    // Confirm `fp.barrier_parked` cleared after `Discard` ran by committing node 4 via VQ.
    let node4_after = pattern(0x6E, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            node4_after.as_ptr(),
            vmm.window_addr(0, 4 * nb) as *mut u8,
            ps as usize,
        );
    }
    vq_a.kick(&[(4 * nb, ps)]);
    assert_eq!(vq_a.wait_status(5000), 0);
    runtime.block_on(window.detach_disk("disk_a", disk_a_cell.clone())).unwrap();
    drop(_parked_guard_a);
    drop(_gate_a);

    // Case 2 (`disk_b`): parked `DetachDisk` blocks a same-disk VQ commit on unprotected node 5
    // from overtaking via `Plan::Fast`; once released, `DetachDisk` runs first and the parked VQ
    // commit fails with `EINVAL` without writing to `disk_b`.
    for node in 0..4u64 {
        let data = pattern((node as u8).wrapping_add(0x41), nb as usize);
        // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                vmm.window_addr(1, node * nb) as *mut u8,
                nb as usize,
            );
        }
    }
    runtime
        .block_on(window.commit_dirty_sync("disk_b", disk_b_cell.clone(), vec![0..4 * nb]))
        .unwrap();

    let base_b = vmm.window_addr(1, 0) as u64;
    let (entered_b, release_b, _gate_b) =
        super::handler::test_hooks::on_reclaim_verify_entered(base_b);
    let (parked_b, _parked_guard_b) = super::handler::test_hooks::on_reclaim_op_parked(base_b);
    crate::governor::set_pressured_for_test(daemon, true);
    entered_b
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("disk_b did not enter verify_reclaim_candidates");

    let node5_b_stale = pattern(0x77, ps as usize);
    // SAFETY: `FakeVmm` owns the `disk_size` window mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(
            node5_b_stale.as_ptr(),
            vmm.window_addr(1, 5 * nb) as *mut u8,
            ps as usize,
        );
    }

    let (detach_tx, detach_rx) = std::sync::mpsc::channel();
    {
        let rt = runtime.clone();
        let win = window.clone();
        let cell = disk_b_cell.clone();
        std::thread::spawn(move || {
            let _ = detach_tx.send(rt.block_on(win.detach_disk("disk_b", cell)));
        });
    }
    parked_b
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("DetachDisk on disk_b was not parked in deferred_reclaim_ops");

    vq_b.kick(&[(5 * nb, ps)]);
    parked_b.recv_timeout(std::time::Duration::from_secs(5)).expect(
        "VQ commit on unprotected node 5 bypassed parked DetachDisk via Plan::Fast (#5069)",
    );
    assert!(
        !vq_b.is_ready(),
        "VQ commit completed while parked DetachDisk and reclaim verification were still gated"
    );

    crate::governor::set_pressured_for_test(daemon, false);
    let _ = release_b.send(());
    assert_eq!(detach_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), Ok(()));
    assert_eq!(
        vq_b.wait_status(5000),
        cladefs_core::Errno::EINVAL.raw().cast_unsigned(),
        "VQ commit parked behind DetachDisk must fail with EINVAL after detach (#5069)"
    );

    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
    joined_within(serving, std::time::Duration::from_secs(10)).unwrap();

    // Verify durable contents on both disks:
    // - `disk_a` node 5 is zeroes (`Discard` ran before VQ commit) and node 4 has `0x6E`.
    // - `disk_b` node 5 is zeroes (`DetachDisk` ran before VQ commit; `0x77` was never persisted).
    let reopened_a = super::handler::open_blocks(&disk_a_embedded).unwrap();
    let mut out = vec![0xFFu8; ps as usize];
    reopened_a.read(5 * nb, &mut out).unwrap();
    assert_eq!(
        out,
        vec![0u8; ps as usize],
        "disk_a node 5 persisted stale bytes past parked Discard (#5069)"
    );
    reopened_a.read(4 * nb, &mut out).unwrap();
    assert_eq!(out, node4_after, "disk_a node 4 did not persist after Discard barrier cleared");

    let reopened_b = super::handler::open_blocks(&disk_b_embedded).unwrap();
    reopened_b.read(5 * nb, &mut out).unwrap();
    assert_eq!(
        out,
        vec![0u8; ps as usize],
        "disk_b node 5 persisted bytes past parked DetachDisk (#5069)"
    );
}
