// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The VM side of ServeMemory and its F_DISK guest, shared by transient and soak.
//! Keep serving maps during commits and reclaim. A second attachment reads through
//! userfaultfd from the committed image, with none of the first attachment's private pages.

use super::stream::{Failure, RESPONSE, TOKEN, ask, bytes, guest_at_within};
use crate::client::CellClient;
use crate::memory_backend::{self, Limits, Listening};
use cladefs_core::extent_requests::protocol as doc4;
use cladefs_core::test_data::noise;
use cladefs_wire::memory_backend::{Entry, FrameError, FromVmm, GuestRegion, ToVmm, recv, send};
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use zerocopy::IntoBytes;

const DEVICE: &str = "disk";
const REPLY_TIMEOUT: Duration = Duration::from_secs(65);
/// Two copy chunks per commit, the first eligible for BlockDevice::stage.
pub(super) const SLOT: usize = 8 << 20;
pub(super) const SLOTS: usize = 8;
const SIZE: usize = SLOTS * SLOT;

struct Window {
    base: usize,
    lazy: AtomicUsize,
    /// How many times the daemon let go of the whole window (`Entry::None` over all of it), as
    /// a detach ends: the sign one has.
    released: AtomicUsize,
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: Last owner of the entire reservation, including all replacement VMAs.
        assert_eq!(unsafe { libc::munmap(self.base as *mut _, SIZE) }, 0);
    }
}

fn checked(result: libc::c_int) {
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}

fn userfaultfd() -> File {
    // SAFETY: No pointer arguments. Only user-mode faults are needed for the test guest.
    let fd =
        unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | libc::O_NONBLOCK | 1) };
    assert!(fd >= 0, "userfaultfd: {}", std::io::Error::last_os_error());
    // SAFETY: The new descriptor has one owner.
    let file = unsafe { File::from_raw_fd(fd as i32) };
    // linux/userfaultfd.h: UFFDIO_API, EVENT_REMAP, WP_HUGETLBFS_SHMEM, WP_UNPOPULATED.
    let mut api = [0xaau64, (1 << 2) | (1 << 12) | (1 << 13), 0];
    // SAFETY: uffdio_api is three u64s, read and written during this call.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), 0xc018aa3f_u64 as _, api.as_mut_ptr()) });
    file
}

impl Window {
    fn apply(&self, uffd: &File, entry: Entry, files: &[File]) {
        // UFFDIO_REGISTER_MODE_MISSING | WP, with MINOR for shmem.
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
        let ps = super::page_size() as usize;
        assert!(offset.is_multiple_of(ps) && len.is_multiple_of(ps) && len > 0);
        assert!(offset.checked_add(len).unwrap() <= SIZE);
        let dst = (self.base + offset) as *mut libc::c_void;
        let prot = if matches!(entry, Entry::None { .. }) {
            libc::PROT_NONE
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        // SAFETY: Either a fresh mapping, or a page-aligned range of our reservation.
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
            // As in Firecracker, publish only registered VMAs. A concurrent load must
            // never see an unregistered zero page during a reclaim or a cold fault.
            let mut reg = [mapped as u64, len as u64, mode, 0];
            // SAFETY: uffdio_register is four u64s and names the live temporary mapping.
            checked(unsafe {
                libc::ioctl(uffd.as_raw_fd(), 0xc020aa00_u64 as _, reg.as_mut_ptr())
            });
            // SAFETY: The temporary mapping and the checked destination are disjoint and owned.
            let moved = unsafe {
                libc::mremap(mapped, len, len, libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED, dst)
            };
            assert_eq!(moved, dst, "{}", std::io::Error::last_os_error());
            if matches!(entry, Entry::Lazy { .. }) {
                self.lazy.fetch_add(len, Ordering::Relaxed);
            }
        } else if matches!(entry, Entry::None { .. }) && offset == 0 && len == SIZE {
            self.released.fetch_add(1, Ordering::Release);
        }
    }

    fn maps(&self, socket: UnixStream, ready: std::sync::mpsc::Sender<()>) {
        let uffd = userfaultfd();
        let region = GuestRegion {
            base_host_virt_addr: self.base as u64,
            size: SIZE,
            offset: 0,
            page_size: super::page_size() as usize,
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
                    send(&socket, &FromVmm::Mapped { id }, &[]).unwrap();
                }
                Ok((ToVmm::Ready, _)) => ready.send(()).unwrap(),
                Err(FrameError::Gone) => break,
                other => panic!("unexpected memory backend message: {other:?}"),
            }
        }
    }
}

struct Attachment {
    guest: UnixStream,
    client: CellClient,
    served: JoinHandle<()>,
}

impl Attachment {
    fn open(path: &Path) -> Self {
        let (client, served) = super::connect(path, SIZE as u64);
        Self::stream(path, client, served).unwrap()
    }

    fn stream(
        path: &Path,
        client: CellClient,
        served: JoinHandle<()>,
    ) -> Result<Self, cladefs_core::Error> {
        let port = path.with_extension("vsock");
        let listener = UnixListener::bind(&port).unwrap();
        if let Err(err) =
            client.guest_stream(false, false, TOKEN, Some(DEVICE), true, false, listener.as_fd())
        {
            std::fs::remove_file(port).unwrap();
            drop(client);
            served.join().unwrap();
            return Err(err.into());
        }
        let guest = guest_at_within(&port, REPLY_TIMEOUT).unwrap();
        std::fs::remove_file(port).unwrap();
        Ok(Self { guest, client, served })
    }

    fn close(self) {
        drop(self.guest);
        drop(self.client);
        self.served.join().unwrap();
    }
}

pub(super) struct Disk {
    pub path: PathBuf,
    window: Arc<Window>,
    socket: UnixStream,
    maps: JoinHandle<()>,
    backend: JoinHandle<Result<(), memory_backend::Error>>,
    attached: Attachment,
}

impl Disk {
    pub fn new(dir: &Path, private_bytes: u64) -> Self {
        let daemon = crate::Daemon::process();
        let tenant = super::default_tenant().unwrap();
        let memory = dir.join("memory");
        let cell = daemon.block_on(async {
            crate::cells::create(
                daemon,
                memory.clone(),
                16 << 20,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, bucket_cell::cell::Kind::Memory, None, true),
            )
            .await
            .unwrap();
            crate::embedded::embed_at(daemon, &memory, tenant.memory_arena().clone()).await.unwrap()
        });
        let path = dir.join("memory.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let limits = Limits {
            disk_private_bytes: private_bytes,
            disk_private_reclaim_on_pressure: false,
            ..Limits::default()
        };
        let backend = memory_backend::serve(
            Listening { listener, socket: path.clone() },
            tenant,
            cell,
            limits,
        );
        let socket = UnixStream::connect(path).unwrap();
        let window = Arc::new(Window {
            base: super::memory(SIZE / super::page_size() as usize).as_ptr() as usize,
            lazy: AtomicUsize::new(0),
            released: AtomicUsize::new(0),
        });
        let mapper = window.clone();
        let stream = socket.try_clone().unwrap();
        let (ready, wait) = std::sync::mpsc::channel();
        let maps = std::thread::spawn(move || mapper.maps(stream, ready));
        wait.recv_timeout(Duration::from_secs(10)).expect("ServeMemory handshake");
        let path = dir.join("image");
        let attached = Attachment::open(&path);
        Self { path, window, socket, maps, backend, attached }
    }

    /// An Ordered reply can legitimately wait through the entire scripted outage.
    /// The cold attachment and all transient tests retain the usual deadline.
    pub fn allow_outage(&self, outage: Duration) {
        self.attached.guest.set_read_timeout(Some(REPLY_TIMEOUT + outage)).unwrap();
    }

    pub fn cell(&self) -> u64 {
        self.attached.client.cell()
    }

    pub fn reclaimed(&self) -> usize {
        self.window.lazy.load(Ordering::Relaxed)
    }

    fn address(&self, slot: usize) -> *mut u8 {
        assert!(slot < SIZE / SLOT);
        (self.window.base + slot * SLOT) as *mut u8
    }

    pub fn write(&mut self, slot: usize, seed: u64) {
        let data = noise(seed, SLOT);
        // SAFETY: One guest writer, a whole slot within the attached window. No
        // references into it survive a remap. The backend synchronizes reclaim via WP.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.address(slot), SLOT) };
    }

    pub fn check(&self, slot: usize, seed: u64) {
        let mut data = vec![0; SLOT];
        // SAFETY: The guest owns this slot until detach and only reads it during this call.
        unsafe { std::ptr::copy_nonoverlapping(self.address(slot), data.as_mut_ptr(), SLOT) };
        let expected = noise(seed, SLOT);
        if data != expected {
            let at = data.iter().zip(&expected).position(|(a, b)| a != b).unwrap();
            panic!("F_DISK slot {slot} seed {seed}, byte {at}: {} != {}", data[at], expected[at]);
        }
    }

    pub fn ordered(&mut self, slot: usize) -> Result<(), Failure> {
        self.ordered_slots(slot..slot + 1)
    }

    pub fn ordered_slots(&mut self, slots: std::ops::Range<usize>) -> Result<(), Failure> {
        assert!(!slots.is_empty() && slots.end <= SLOTS);
        let run = doc4::DirtyRun {
            offset: ((slots.start * SLOT) as u64).to_le(),
            len: ((slots.len() * SLOT) as u64).to_le(),
        };
        self.commit(doc4::VIRTIO_EXTENT_COMMIT_DIRTY, run.as_bytes())
    }

    pub fn uploaded(&mut self) -> Result<(), Failure> {
        self.commit(doc4::VIRTIO_EXTENT_COMMIT_UPLOADED, &[])
    }

    fn commit(&mut self, flags: u32, data: &[u8]) -> Result<(), Failure> {
        let request =
            bytes(doc4::VIRTIO_EXTENT_T_COMMIT, flags, Some(doc4::CommitArgs::default()), data);
        ask(&mut self.attached.guest, &request, RESPONSE).map(drop)
    }

    /// Detach drains queued snapshots without a full scan that could rewrite lost data.
    pub fn cold(mut self) -> Self {
        self.attached.close();
        let before = self.window.lazy.load(Ordering::Relaxed);
        self.attached = Attachment::open(&self.path);
        assert!(self.reclaimed() > before, "no populated image to fault back in");
        self
    }

    /// Reuse the same VM memory backend across a cold version open. The caller
    /// can interrupt bucket access after the writer has published and detached.
    pub fn into_version(mut self, outage: impl FnOnce() -> JoinHandle<()>) -> Self {
        let daemon = crate::Daemon::process();
        let cell = cladefs_core::CellId { tenant: 0, id: self.attached.client.cell() };
        let version = daemon.block_on(async {
            let version =
                crate::cells::make_version(daemon, self.path.clone(), None).await.unwrap();
            crate::cells::sync(daemon, self.path.clone()).await.unwrap();
            version
        });
        self.attached.close();
        let attempt = || {
            let (stream, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn(move || {
                crate::server::serve_connection(server, super::default_tenant().unwrap())
            });
            let opened = CellClient::over(
                stream,
                Path::new(&cell.to_string()),
                crate::client::Opening::DiskVersion(version),
            );
            match opened {
                Ok(client) => Attachment::stream(&self.path, client, served),
                Err(err) => {
                    served.join().unwrap();
                    Err(err)
                }
            }
        };
        let recovery = outage();
        let opened = attempt();
        recovery.join().unwrap();
        self.attached = opened.unwrap_or_else(|err| {
            eprintln!("version open during bucket outage failed: {err}");
            attempt().unwrap()
        });
        self
    }

    pub fn finish(self) {
        self.attached.close();
        self.socket.shutdown(std::net::Shutdown::Both).unwrap();
        self.maps.join().unwrap();
        self.backend.join().unwrap().unwrap();
    }
}

/// Board 17613: a VM process that hangs up its disk's cell as it exits lets go of its window, which
/// is then its own: its VMM unmaps or reuses it, unordered with the daemon's detach, and what it
/// stored there but never committed is its own to lose. The detach judges none of it: nothing it
/// logs calls the window's pages untracked mutations or a failed verification, as the KASAN
/// nightly's "reading live DAX window: Bad address" did when a verify on detach raced an exiting
/// VMM. Its stores uncommitted make any verify of them at the detach say so, every time, with no
/// race to win.
#[test]
fn a_window_let_go_is_not_judged() {
    let log = crate::logging::capture();
    super::host();
    let dir = tempfile::tempdir().unwrap();
    let mut disk = Disk::new(dir.path(), 64 << 20);
    disk.write(0, 1);
    disk.ordered(0).unwrap();
    // Stored, never committed: the guest's to lose as its VM goes.
    disk.write(1, 2);
    let released = disk.window.released.load(Ordering::Acquire);
    disk.attached.close();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while disk.window.released.load(Ordering::Acquire) == released {
        assert!(std::time::Instant::now() < deadline, "the daemon never detached the disk");
        std::thread::sleep(Duration::from_millis(10));
    }
    let judged: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.contains("UNTRACKED DAX MUTATION") || line.contains("DAX VERIFY ERROR"))
        .cloned()
        .collect();
    assert!(judged.is_empty(), "a window its VM let go of was judged: {judged:#?}");
    disk.socket.shutdown(std::net::Shutdown::Both).unwrap();
    disk.maps.join().unwrap();
    disk.backend.join().unwrap().unwrap();
}
