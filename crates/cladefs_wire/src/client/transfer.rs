// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Reads, writes and the lazily registered shared transfer area.

use super::*;
use crate::codec::{Area, Data, ReadInto};
use cladefs_core::{VolatileSlice, VolatileSliceMut, WriteBarriers};
use std::ptr::NonNull;

impl CellClient {
    /// Reads into `buffers` the bytes at `offset` in `extent` (`READ`).
    pub fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &mut [VolatileSliceMut],
    ) -> Result<()> {
        blocking(self.read_async(extent, offset, buffers))
    }

    /// [`CellClient::read`], waiting for the daemon holding no thread.
    pub async fn read_async(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &mut [VolatileSliceMut<'_>],
    ) -> Result<()> {
        let len: usize = buffers.iter().map(VolatileSliceMut::len).sum();
        let read = |into| Request::Read { extent, offset, len: len as u64, into };
        if (1..=self.transfer.shape.slot).contains(&len) {
            let transfer = self.transfer.get_or_init(&self.client).await?;
            if let Some(slot) = Transfer::take(&transfer, len) {
                let into = ReadInto::Transfer { at: slot.offset() };
                self.client.request_keeping(&read(into), &slot).await?;
                let data = slot.bytes(len);
                let mut at = 0;
                for buffer in buffers {
                    at += buffer.copy_from(&data[at..]);
                }
                return Ok(());
            }
        }
        let reply = self.client.request(&read(ReadInto::Reply)).await?;
        if reply.payload.len() != len {
            return Err(Errno::EIO);
        }
        let mut at = 0;
        for buffer in buffers {
            at += buffer.copy_from(&reply.payload[at..]);
        }
        Ok(())
    }

    /// Writes the bytes of `buffers`, in order, at `offset` in `extent` (`WRITE`).
    pub fn write(&self, extent: ExtentId, offset: u64, buffers: &[VolatileSlice]) -> Result<()> {
        self.write_with_barriers(extent, offset, buffers, WriteBarriers::default())
    }

    /// Writes, ordered with `barriers`, in one round trip to the daemon
    /// ([`OpenCell::write_with_barriers`](crate::OpenCell::write_with_barriers)).
    pub fn write_with_barriers(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &[VolatileSlice],
        barriers: WriteBarriers<'_>,
    ) -> Result<()> {
        blocking(self.write_with_barriers_async(extent, offset, buffers, barriers))
    }

    /// [`CellClient::write_with_barriers`], waiting for the daemon holding no thread.
    pub async fn write_with_barriers_async(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &[VolatileSlice<'_>],
        barriers: WriteBarriers<'_>,
    ) -> Result<()> {
        let len: usize = buffers.iter().map(VolatileSlice::len).sum();
        if (1..=self.transfer.shape.slot).contains(&len) {
            let transfer = self.transfer.get_or_init(&self.client).await?;
            if let Some(mut slot) = Transfer::take(&transfer, len) {
                cladefs_core::memory::gather(buffers, 0, slot.bytes_mut(len));
                let data = Data::Transfer { at: slot.offset(), len: len as u64 };
                let write = Request::Write { extent, offset, data, barriers };
                return self.client.request_keeping(&write, &slot).await.map(drop);
            }
        }
        // cladefs TASK-661: acquire request-credit backpressure before reading guest buffers, and
        // stream `buffers` through the sender's single bounded scratch buffer instead of gathering
        // a multi-MiB `Vec` per write on the VMM heap.
        let reply = self.client.write_inline(extent, offset, len as u64, buffers, barriers);
        reply.await.map(drop)
    }

    /// How many reads and writes moved their data through the transfer area.
    #[cfg(any(test, feature = "testing"))]
    pub fn transfers(&self) -> u64 {
        self.transfer.get().map_or(0, |transfer| transfer.used.load(Ordering::Relaxed))
    }

    /// Attaches this connection's cell as a daemon-managed block image (`BLOCK_ATTACH`), returning
    /// its current byte size and block size.
    pub fn block_attach(&self) -> Result<crate::codec::BlockAttached> {
        blocking(self.block_attach_async())
    }

    /// Async variant of [`CellClient::block_attach`].
    pub async fn block_attach_async(&self) -> Result<crate::codec::BlockAttached> {
        let reply = self.client.request(&Request::BlockAttach).await?;
        crate::codec::BlockAttached::decode(&reply.header)
    }

    /// Maps and warms `offset..offset + len` of the attached block image into the connection's
    /// DAX window (`BLOCK_FAULT`), returning a per-unit zero-page bitmask (bit `i` = 1 iff unit
    /// `offset + i * map_unit` is a hole/zeros).
    pub fn block_fault(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        blocking(self.block_fault_async(offset, len))
    }

    /// Async variant of [`CellClient::block_fault`].
    pub async fn block_fault_async(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let reply = self.client.request(&Request::BlockFault { offset, len, read: false }).await?;
        Ok(reply.payload)
    }

    /// Reads up to `out.len()` bytes starting at `offset` from the attached block image
    /// (`BLOCK_FAULT` with `BLOCK_FAULT_READ`), returning the number of bytes read.
    pub fn block_read(&self, offset: u64, out: &mut [u8]) -> Result<usize> {
        blocking(self.block_read_async(offset, out))
    }

    /// Async variant of [`CellClient::block_read`].
    pub async fn block_read_async(&self, offset: u64, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let reply = self
            .client
            .request(&Request::BlockFault { offset, len: out.len() as u64, read: true })
            .await?;
        if reply.payload.len() > out.len() {
            return Err(Errno::EIO);
        }
        let n = reply.payload.len();
        out[..n].copy_from_slice(&reply.payload);
        Ok(n)
    }

    /// Commits dirty byte `runs` whose bytes live in `buffers` (in run order) to the attached
    /// block image (`BLOCK_COMMIT`). Uses the shared transfer area when the payload fits a slot,
    /// streaming inline otherwise.
    pub fn block_commit(
        &self,
        runs: &[crate::codec::BlockRun],
        buffers: &[VolatileSlice<'_>],
        size: Option<u64>,
        sync: bool,
        uploaded: bool,
        more: bool,
    ) -> Result<()> {
        blocking(self.block_commit_async(runs, buffers, size, sync, uploaded, more))
    }

    /// Async variant of [`CellClient::block_commit`].
    pub async fn block_commit_async(
        &self,
        runs: &[crate::codec::BlockRun],
        buffers: &[VolatileSlice<'_>],
        size: Option<u64>,
        sync: bool,
        uploaded: bool,
        more: bool,
    ) -> Result<()> {
        let len: usize = buffers.iter().map(VolatileSlice::len).sum();
        if (1..=self.transfer.shape.slot).contains(&len) {
            let transfer = self.transfer.get_or_init(&self.client).await?;
            if let Some(mut slot) = Transfer::take(&transfer, len) {
                cladefs_core::memory::gather(buffers, 0, slot.bytes_mut(len));
                let req = Request::BlockCommit {
                    runs: std::borrow::Cow::Borrowed(runs),
                    data: Data::Transfer { at: slot.offset(), len: len as u64 },
                    size,
                    sync,
                    uploaded,
                    more,
                };
                return self.client.request_keeping(&req, &slot).await.map(drop);
            }
        }
        self.client
            .block_commit_inline(runs, len as u64, buffers, size, sync, uploaded, more)
            .await
            .map(drop)
    }

    /// Discards whole blocks `offset..offset + len` on the attached block image (`BLOCK_DISCARD`).
    pub fn block_discard(&self, offset: u64, len: u64) -> Result<()> {
        blocking(self.block_discard_async(offset, len))
    }

    /// Async variant of [`CellClient::block_discard`].
    pub async fn block_discard_async(&self, offset: u64, len: u64) -> Result<()> {
        self.client.request(&Request::BlockDiscard { offset, len }).await.map(drop)
    }
}

/// Lazily creates and registers a connection's transfer area on the first non-DAX read or write
/// that fits a slot (board 11707, hotbed question 575). Idle and DAX-only connections allocate no
/// shared memory and pay no startup `TRANSFER` RTT. Cancellation-safe and safe under
/// [`spawn_on_replies`] (which polls inline inside `Waker::wake`): locks are always dropped before
/// waking waiters, and an in-flight `TRANSFER` stays alive so a later caller awaits the same reply
/// instead of sending a duplicate `TRANSFER` (`EEXIST`).
pub(super) struct LazyTransfer {
    /// The area it registers.
    shape: TransferShape,
    ready: OnceLock<Arc<Transfer>>,
    init: Mutex<Option<Arc<TransferInFlight>>>,
}

struct TransferInFlight {
    state: Mutex<InFlightState>,
}

struct InFlightState {
    reply: Option<BoxFuture<'static, Result<Arc<Transfer>>>>,
    done: Option<Result<Arc<Transfer>>>,
    wakes: u64,
    waiters: Vec<std::task::Waker>,
}

impl std::task::Wake for TransferInFlight {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters = {
            let mut state = self.state.lock().unwrap();
            state.wakes = state.wakes.wrapping_add(1);
            std::mem::take(&mut state.waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }
}

impl LazyTransfer {
    pub(super) fn new(shape: TransferShape) -> Self {
        Self { shape, ready: OnceLock::new(), init: Mutex::new(None) }
    }

    #[cfg(any(test, feature = "testing"))]
    fn get(&self) -> Option<&Arc<Transfer>> {
        self.ready.get()
    }

    async fn get_or_init(&self, client: &Arc<Client>) -> Result<Arc<Transfer>> {
        if let Some(transfer) = self.ready.get() {
            return Ok(transfer.clone());
        }
        let in_flight = {
            let mut init = self.init.lock().unwrap();
            if let Some(transfer) = self.ready.get() {
                return Ok(transfer.clone());
            }
            if let Some(existing) = init.as_ref() {
                existing.clone()
            } else {
                let client = client.clone();
                let shape = self.shape;
                let reply: BoxFuture<'static, Result<Arc<Transfer>>> = Box::pin(async move {
                    #[cfg(not(target_os = "linux"))]
                    let shm_prefix = client.shm_prefix.as_deref();
                    #[cfg(target_os = "linux")]
                    let shm_prefix: Option<&str> = None;
                    let (transfer, file) = Transfer::make(shape, shm_prefix)
                        .map_err(|err| err.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?;
                    let reply = {
                        let area = Request::Transfer {
                            len: transfer.len() as u64,
                            area: Area(file.as_fd()),
                        };
                        client.request(&area)
                    };
                    drop(file);
                    reply.await?;
                    Ok(Arc::new(transfer))
                });
                let created = Arc::new(TransferInFlight {
                    state: Mutex::new(InFlightState {
                        reply: Some(reply),
                        done: None,
                        wakes: 0,
                        waiters: Vec::new(),
                    }),
                });
                *init = Some(created.clone());
                created
            }
        };
        std::future::poll_fn(|cx| {
            loop {
                let (mut fut, epoch) = {
                    let mut state = in_flight.state.lock().unwrap();
                    if let Some(result) = &state.done {
                        return std::task::Poll::Ready(result.clone());
                    }
                    match state.reply.take() {
                        Some(fut) => (fut, state.wakes),
                        None => {
                            state.waiters.push(cx.waker().clone());
                            return std::task::Poll::Pending;
                        }
                    }
                };
                let waker = std::task::Waker::from(in_flight.clone());
                let mut sub_cx = std::task::Context::from_waker(&waker);
                match fut.as_mut().poll(&mut sub_cx) {
                    std::task::Poll::Ready(result) => {
                        if let Ok(transfer) = &result {
                            self.ready.get_or_init(|| transfer.clone());
                        }
                        let waiters = {
                            let mut state = in_flight.state.lock().unwrap();
                            state.done = Some(result.clone());
                            std::mem::take(&mut state.waiters)
                        };
                        {
                            let mut init = self.init.lock().unwrap();
                            if init.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &in_flight)) {
                                *init = None;
                            }
                        }
                        for waiter in waiters {
                            waiter.wake();
                        }
                        return std::task::Poll::Ready(result);
                    }
                    std::task::Poll::Pending => {
                        let mut state = in_flight.state.lock().unwrap();
                        state.reply = Some(fut);
                        if state.wakes != epoch {
                            continue;
                        }
                        state.waiters.push(cx.waker().clone());
                        return std::task::Poll::Pending;
                    }
                }
            }
        })
        .await
    }
}

/// A connection's transfer area ([`TRANSFER`]): shared memory the daemon maps too, in slots, each
/// a read's or a write's at a time, which moves its data there rather than through the socket
/// (TASK-26.18.6). A read or write larger than a slot, or that finds none free, goes through the
/// socket.
struct Transfer {
    addr: NonNull<u8>,
    /// Its slots' size and number.
    shape: TransferShape,
    /// The slots no read or write has.
    free: Mutex<Vec<usize>>,
    /// How many reads and writes took a slot.
    used: AtomicU64,
}

// SAFETY: Shared memory mapped for the area's life; each slot is one request's at a time.
unsafe impl Send for Transfer {}
// SAFETY: as Send's: threads sharing it take slots through `free`'s lock, and touch only their
// own slot's memory until they give it back.
unsafe impl Sync for Transfer {}

/// The size and number of a transfer area's slots, as its cell's requests need them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TransferShape {
    /// The bytes of a slot: the most one read or write moves through it.
    slot: usize,
    /// The slots: how many reads and writes move their data through it at once.
    slots: usize,
}

impl TransferShape {
    /// A VM's cell: a slot as large as most of the guest's requests, as many as the daemon serves
    /// a connection's at once.
    const VM: Self = Self { slot: 256 << 10, slots: 8 };

    /// A SQLite cell's (board 16889): one connection's one writer, whose reads are its window's
    /// rather than requests, and whose writes are pages, a commit's in a few runs. Two slots of 16
    /// pages, an eighth of [`VM`](Self::VM)'s area, which every cell that wrote holds resident (its
    /// pages written once, [`Transfer::make`]): a database a process holds thousands of costs that
    /// many times over. A larger write goes through the socket, as one that finds no slot free.
    const SQLITE: Self = Self { slot: 64 << 10, slots: 2 };

    /// The area a cell opened so needs.
    pub(super) fn of(opening: &Opening) -> Self {
        match opening {
            Opening::ExistingSqlite
            | Opening::SqliteVersion(_)
            | Opening::Create(_, Kind::Sqlite) => Self::SQLITE,
            _ => Self::VM,
        }
    }

    /// The bytes of its area.
    fn len(self) -> usize {
        self.slot * self.slots
    }
}

impl Transfer {
    /// The bytes of the area.
    fn len(&self) -> usize {
        self.shape.len()
    }

    /// A transfer area of `shape`, mapped, pre-populated once, and fixed at its size
    /// ([`fixed_shared_memory`]).
    fn make(
        shape: TransferShape,
        shm_prefix: Option<&str>,
        // VM transfer memfds live outside the simulation.
    ) -> std::io::Result<(Self, std::fs::File)> {
        let len = shape.len();
        let file = fixed_shared_memory(len as u64, shm_prefix)?;
        // SAFETY: Maps the shared memory, of its size.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                std::os::fd::AsRawFd::as_raw_fd(&file),
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        // cladefs: write every page once before handing the memfd to the daemon, so the kernel
        // charges every page to this VM process and the daemon can verify hole-free once at
        // `TransferArea::map` (TASK-547, board 11707, hotbed question 575). Written, not advised
        // (`MADV_POPULATE_WRITE`): a VM process's seccomp filter allows no more calls than it
        // needs.
        let page_size = cladefs_core::pages::page_size() as usize;
        for page in (0..len).step_by(page_size) {
            // SAFETY: Within the mapping we just made, before sharing it with the daemon.
            unsafe { addr.cast::<u8>().add(page).write_volatile(0) };
        }
        let transfer = Self {
            addr: NonNull::new(addr.cast()).unwrap(),
            shape,
            free: Mutex::new((0..shape.slots).rev().collect()),
            used: AtomicU64::new(0),
        };
        Ok((transfer, file))
    }

    /// A free slot of `transfer` for `len` bytes, if one is free and holds them.
    fn take(transfer: &Arc<Self>, len: usize) -> Option<Slot> {
        if len == 0 || len > transfer.shape.slot {
            return None;
        }
        let index = transfer.free.lock().unwrap().pop()?;
        transfer.used.fetch_add(1, Ordering::Relaxed);
        Some(Slot(Arc::new(TakenSlot { transfer: transfer.clone(), index })))
    }
}

/// cladefs: shared memory of `len` bytes, which no process can shrink, as a transfer area's must
/// not, as the daemon maps it only so and would fault past a new end. On Linux, a memfd sealed at
/// its size: not against more seals, as the daemon seals it against writes once it mapped it
/// (TASK-547). On macOS, which has no memfd nor seals, a POSIX shared memory object, unlinked as
/// it is made: the kernel resizes one never again once it is sized, which the daemon checks
/// (`server::seals`, board 13065, hotbed question 566).
// VM shared-memory transfer memfd runs outside the simulation.
#[cfg(target_os = "linux")]
fn fixed_shared_memory(len: u64, _shm_prefix: Option<&str>) -> std::io::Result<std::fs::File> {
    // SAFETY: The name is a C string.
    let fd = unsafe {
        libc::memfd_create(
            c"cladefs-transfer".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: Just created, and owned here; memfd handle lives outside the simulation.
    let fd = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let file = std::fs::File::from(fd);
    file.set_len(len)?;
    let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    // SAFETY: Seals the descriptor's memory, which this process made.
    if unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&file), libc::F_ADD_SEALS, seals) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

/// cladefs: [`fixed_shared_memory`] on macOS: a POSIX shared memory object, of a random name, which
/// no other process of the user's guesses to open before it is unlinked, at once (made anew if one
/// was there by it), then sized once and for all. When `shm_prefix` names a macOS App Group
/// container (`<TeamID>.<group>`), prefixes the name with `<group>/` so App Sandboxed extensions
/// satisfy macOS Seatbelt's `ipc-posix-shm` rule while staying within `PSHMNAMLEN` (31 bytes).
// VM POSIX shared-memory transfer handle runs outside the simulation.
#[cfg(not(target_os = "linux"))]
fn fixed_shared_memory(len: u64, shm_prefix: Option<&str>) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    let (name, fd) = loop {
        // Within macOS's 31 bytes of a name (PSHMNAMLEN).
        let name = if let Some(prefix) = shm_prefix {
            let hex_len = (31usize.saturating_sub(prefix.len() + 1)).min(16);
            // POSIX shared memory names must be unpredictable outside the simulation.
            let full_hex = format!("{:016x}", rand::random::<u64>());
            format!("{prefix}/{}", &full_hex[..hex_len])
        } else {
            // POSIX shared memory names must be unpredictable outside the simulation.
            format!("/cladefs-{:016x}", rand::random::<u64>())
        };
        let name = std::ffi::CString::new(name).map_err(std::io::Error::other)?;
        // SAFETY: The name is a C string; the mode an int, as the variadic call takes it. Not
        // `O_CLOEXEC`, which macOS's `shm_open` refuses (`EINVAL`): set below.
        let fd = unsafe {
            libc::shm_open(
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            break (name, fd);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    };
    // SAFETY: Just created, and owned here; POSIX shm handle lives outside the simulation.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    // SAFETY: Sets a flag of the descriptor this process just made.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: Unlinks the name just made, whose object `file` keeps.
    if unsafe { libc::shm_unlink(name.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    file.set_len(len)?;
    Ok(file)
}

impl Drop for Transfer {
    fn drop(&mut self) {
        // SAFETY: Unmaps the area, which no slot is had of any more.
        unsafe { libc::munmap(self.addr.as_ptr().cast(), self.len()) };
    }
}

/// A slot of the transfer area, a request's: taken from the area's free slots while the request's
/// caller has it, and while the daemon may access it, until it answers the request
/// ([`Client::request_keeping`]).
pub(super) struct Slot(pub(super) Kept);

/// A slot taken, given back once neither the request's caller nor its waiting for the daemon's
/// answer has it.
pub(super) type Kept = Arc<TakenSlot>;

/// A slot taken from its transfer area, given back as it is dropped.
pub(super) struct TakenSlot {
    transfer: Arc<Transfer>,
    index: usize,
}

impl Slot {
    /// Where it is in the area.
    fn offset(&self) -> u64 {
        (self.0.index * self.0.transfer.shape.slot) as u64
    }

    /// Its first `len` bytes, which the daemon has left as they are: before the request, or once
    /// it replied.
    fn bytes(&self, len: usize) -> &[u8] {
        assert!(len <= self.0.transfer.shape.slot);
        // SAFETY: within the area, mapped while `self.0.transfer` is held, `len` bytes from the
        // slot's start, at most a slot's; no other request has the slot until it is given back,
        // when neither this nor the request's waiting holds it (`TakenSlot`'s drop), and the
        // daemon, which writes it in serving a read, has answered: the caller reads only once it
        // did.
        unsafe {
            std::slice::from_raw_parts(
                self.0.transfer.addr.as_ptr().add(self.offset() as usize),
                len,
            )
        }
    }

    /// Its first `len` bytes, to write, before the request is made.
    fn bytes_mut(&mut self, len: usize) -> &mut [u8] {
        assert!(len <= self.0.transfer.shape.slot);
        // SAFETY: as `bytes`'s, and before the request is made, the daemon has no access to it.
        unsafe {
            std::slice::from_raw_parts_mut(
                self.0.transfer.addr.as_ptr().add(self.offset() as usize),
                len,
            )
        }
    }
}

impl Drop for TakenSlot {
    fn drop(&mut self) {
        self.transfer.free.lock().unwrap().push(self.index);
    }
}
