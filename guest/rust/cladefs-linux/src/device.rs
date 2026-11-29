// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The extent-store device the filesystem lives on (guest/linux/fs/cladefs/device.h, backlog
//! doc-4), as Fxfs's `Device`.
//!
//! Each operation is one or more of the device's requests, which the device completes from its
//! interrupt: a request's future wakes then. Its data is a transfer buffer, which the kernel's
//! allocator made, as the device needs, and which a request's future holds until the device is
//! done with it, waiting for the device if the future is dropped first.
//!
//! Extents are open from their first write until the next request that seals them (doc-4): a
//! COMMIT, or a WRITE with a barrier. What Fxfs may take for open is what the allocator minted
//! since (`OpenExtents`), which it writes before the next; the DAX window maps only what is sealed
//! (backlog doc-13), and requests that seal go through the device's seal count, which tells it when
//! (device.h). A seal waits for the writes in flight, and keeps others out until it ends (`Seal`):
//! the device applies a request in flight while a barrier is on either side of it, a write's
//! several requests on both.
//!
//! cladefs: frozen with its filesystem (`Freezer`), the device takes no writes, frees or commits
//! until it thaws: those wait at its `Gate`, as a snapshot of the VM is taken, which a VM restored
//! from, with a cell of its own, thaws in (TASK-39.1).

use anyhow::{Error, anyhow};
use async_trait::async_trait;
use core::ffi::{c_char, c_int, c_void};
use futures::future::try_join_all;
use futures::task::AtomicWaker;
use fxfs::errors::FxfsError;
use fxfs_posix::Errno;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;
use storage_device::buffer::{BufferFuture, BufferRef, MutableBufferRef, TransferBudget};
use storage_device::{
    Device, ExtentId, NoExtent, OpenExtents, OtherCell, SealedExtent, WriteFlags, WriteOptions,
};

mod ffi {
    use core::ffi::{c_char, c_int, c_void};

    /// `struct cladefs_device`.
    #[repr(C)]
    pub struct Device {
        _private: [u8; 0],
    }

    /// `struct cladefs_device_info`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Info {
        pub block_size: u32,
        pub max_io: u32,
        pub max_root: u32,
        pub flags: u32,
        pub cell: u64,
        pub max_extent: u64,
    }

    /// `struct cladefs_device_op`.
    #[repr(C)]
    pub struct Op {
        pub type_: u32,
        pub flags: u32,
        pub cell: u64,
        pub sequence: u64,
        pub offset: u64,
        pub data: *mut c_void,
        pub len: u32,
        pub root_len: u32,
        pub root: *mut c_void,
    }

    unsafe extern "C" {
        pub fn cladefs_device_find(tag: *const c_char, len: usize, info: *mut Info) -> *mut Device;
        pub fn cladefs_device_put(dev: *mut Device);
        pub fn cladefs_device_capacity(
            dev: *mut Device,
            capacity: *mut u64,
            asked: *mut u64,
        ) -> c_int;
        pub fn cladefs_device_seal_begin(dev: *mut Device);
        pub fn cladefs_device_seal_end(dev: *mut Device);
        pub fn cladefs_device_submit(
            dev: *mut Device,
            op: *const Op,
            done: extern "C" fn(arg: *mut c_void, status: c_int),
            arg: *mut c_void,
        ) -> c_int;
    }
}

// The device's requests and their flags (linux/virtio_extent.h).
const T_READ: u32 = 1;
const T_WRITE: u32 = 2;
const T_FREE: u32 = 3;
const T_COMMIT: u32 = 6;
const T_ROOT: u32 = 7;
const T_INFO: u32 = 8;
const T_RESIZED: u32 = 9;
const T_FREEZE: u32 = 10;
const T_RESERVE: u32 = 18;
const RESIZED_TOOK: u32 = 1 << 0;
const FREEZE_FROZEN: u32 = 1 << 0;
const WRITE_BARRIER: u32 = 1 << 0;
const WRITE_COMMIT: u32 = 1 << 1;
const WRITE_UPLOADED: u32 = 1 << 2;
const WRITE_ROOT: u32 = 1 << 3;
const COMMIT_UPLOADED: u32 = 1 << 0;
const COMMIT_ROOT: u32 = 1 << 1;
const FREE_MANY: u32 = 1 << 0;
// `struct cladefs_device_info`'s flags (device.h).
const DEVICE_WRITE_COMMIT: u32 = 1 << 0;
const DEVICE_FREEZE: u32 = 1 << 1;
const DEVICE_FREE_MANY: u32 = 1 << 3;
const DEVICE_GRANT: u32 = 1 << 4;

/// cladefs: the most extents a `FREE` names with `FREE_MANY`: its arguments' one, and its data's,
/// a page of `virtio_extent_id`s.
const FREE_MANY_MAX: usize = 1 + 4096 / 16;

// The device's errors (doc-4).
const EPERM: c_int = 1;
const ENOENT: c_int = 2;
const ENOSPC: c_int = 28;
const EROFS: c_int = 30;
const ESTALE: c_int = 116;

/// The most bytes of transfer buffers alive at once: kvmalloc's, each its own (board 10541), as
/// many as the 16 MiB pool they were carved from before held.
const TRANSFER_BUDGET: usize = 16 << 20;

/// `struct virtio_extent_info`: little-endian.
#[repr(C)]
#[derive(Default)]
struct InfoReply {
    capacity: u64,
    used: u64,
    available: u64,
    next_sequence: u64,
    sequence_floor: u64,
    /// `DEVICE_FREEZE`: the cell the guest mints extents of.
    cell: u64,
}

/// What a request's future and the device's completion share.
struct Completion {
    /// The device's status once it is done: 0, or a -errno.
    status: AtomicI32,
    done: AtomicBool,
    waker: AtomicWaker,
}

/// Called by the device, from its interrupt, once it is done with a request: wakes its future.
extern "C" fn complete(arg: *mut c_void, status: c_int) {
    // SAFETY: `submit` gave up this reference for the call, once.
    let completion = unsafe { Arc::from_raw(arg as *const Completion) };
    completion.status.store(status, Ordering::Relaxed);
    completion.done.store(true, Ordering::Release);
    completion.waker.wake();
}

/// A request the device has, done once its future is; its data is borrowed for `'a`.
struct Request<'a> {
    completion: Arc<Completion>,
    _data: PhantomData<&'a mut [u8]>,
}

impl Request<'_> {
    fn poll_done(&self, cx: &mut Context<'_>) -> Poll<c_int> {
        self.completion.waker.register(cx.waker());
        if self.completion.done.load(Ordering::Acquire) {
            Poll::Ready(self.completion.status.load(Ordering::Relaxed))
        } else {
            Poll::Pending
        }
    }
}

impl Future for Request<'_> {
    type Output = c_int;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<c_int> {
        self.poll_done(cx)
    }
}

impl Drop for Request<'_> {
    /// Waits for the device to be done with the request's data.
    fn drop(&mut self) {
        if !self.completion.done.load(Ordering::Acquire) {
            linux_rt::block_on(std::future::poll_fn(|cx| self.poll_done(cx)));
        }
    }
}

/// The extent-store device Fxfs lives on. See the module docs.
pub struct ExtentDevice {
    device: NonNull<ffi::Device>,
    info: ffi::Info,
    /// cladefs: how many bytes the cell holds at most, as resizing changes it (`Resizer`).
    capacity: Arc<AtomicU64>,
    allocator: TransferBudget,
    /// What Fxfs may take for open, which `sealer` seals.
    open: Arc<OpenExtents>,
    /// What seals the extents open.
    sealer: Sealer,
    /// cladefs: the syncs wanting uploaded commits in progress (`Uploading`).
    uploading: Arc<AtomicUsize>,
    /// cladefs: what writes, frees and commits pass, unless the device is frozen.
    gate: Arc<Gate>,
    /// cladefs: the guest's cell, which thawing may change (`Freezer`).
    cell: Arc<AtomicU64>,
    /// cladefs: incremented on every `FrozenDevice::unfreeze` while `gate` is still closed, so a
    /// pre-freeze `grant` blocked on `gate` sees it went stale across freeze/thaw (board 14982,
    /// hotbed review 253).
    freeze_epoch: Arc<AtomicU64>,
    /// cladefs: whether its filesystem writes nothing, mounted read-only (-o ro):
    /// then it commits nothing either, as it flushes or closes (`writing_nothing`).
    writes_nothing: bool,
}

/// cladefs: what requests pass through, each holding a `Passage` while it is in progress, unless
/// the gate is closed: then they wait for it to open. The device's writes, frees and commits pass
/// one while the device isn't frozen with its filesystem (`Freezer`), and the writes that seal
/// nothing another while no seal is in progress (`Seal`).
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    /// Notified as the gate opens, and as a passage ends.
    changed: event_listener::Event,
}

#[derive(Default)]
struct GateState {
    closed: bool,
    passages: usize,
}

/// A request through the `Gate`, in progress until dropped.
struct Passage(Arc<Gate>);

impl Gate {
    /// Passes, once the gate is open.
    async fn pass(self: &Arc<Self>) -> Passage {
        self.pass_held(None).await
    }

    /// Passes, once the gate is open: if it waited, counted in `held`, if given.
    async fn pass_held(self: &Arc<Self>, held: Option<&Timed>) -> Passage {
        let began = Instant::now();
        let mut waited = false;
        loop {
            let opened = self.changed.listen();
            {
                let mut state = self.state.lock().unwrap();
                if !state.closed {
                    state.passages += 1;
                    if let Some(held) = held.filter(|_| waited) {
                        held.add(began);
                    }
                    return Passage(self.clone());
                }
            }
            waited = true;
            opened.await;
        }
    }

    /// Closes the gate, and waits for the passages in progress to end.
    async fn close(&self) {
        self.state.lock().unwrap().closed = true;
        loop {
            let ended = self.changed.listen();
            if self.state.lock().unwrap().passages == 0 {
                return;
            }
            ended.await;
        }
    }

    fn open(&self) {
        self.state.lock().unwrap().closed = false;
        self.changed.notify(usize::MAX);
    }
}

impl Drop for Passage {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().passages -= 1;
        self.0.changed.notify(usize::MAX);
    }
}

/// cladefs: what makes the device's commits uploaded (`COMMIT_UPLOADED`). doc-2 asks that of sync,
/// syncfs and unmount only: fsync keeps its ordering, but need not wait for the host's disk, and
/// the device's other commits are barriers only, which the host makes local soon after. Commits
/// closing are always uploaded.
#[derive(Clone)]
pub struct Uploading(Arc<AtomicUsize>);

impl Uploading {
    /// Makes the device's commits uploaded until the guard returned drops.
    pub fn begin(&self) -> UploadingGuard {
        self.0.fetch_add(1, Ordering::SeqCst);
        UploadingGuard(self.0.clone())
    }
}

/// While it lives, the device's commits are uploaded (`Uploading::begin`).
pub struct UploadingGuard(Arc<AtomicUsize>);

impl Drop for UploadingGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// cladefs: how many of something there were, and their nanoseconds, all told; and how many took
/// each power of two of time (TASK-111.6), as the C side's histograms (fs/cladefs/hist.h) count
/// them: bucket k those under 1.024 us times 2 to the k, the last the rest.
#[derive(Default)]
pub struct Timed {
    pub count: AtomicU64,
    pub ns: AtomicU64,
    pub hist: [AtomicU64; HIST_BUCKETS],
}

/// The buckets of a histogram of times ([`Timed`]).
pub const HIST_BUCKETS: usize = 24;

impl Timed {
    /// Counts one, which began at `began`.
    fn add(&self, began: Instant) {
        let ns = began.elapsed().as_nanos() as u64;
        self.count.fetch_add(1, Ordering::Relaxed);
        self.ns.fetch_add(ns, Ordering::Relaxed);
        let bucket = (u64::BITS - (ns >> 10).leading_zeros()) as usize;
        self.hist[bucket.min(HIST_BUCKETS - 1)].fetch_add(1, Ordering::Relaxed);
    }

    /// Its histogram's buckets' counts, comma-separated.
    pub fn hist(&self) -> String {
        let counts = self.hist.iter().map(|count| count.load(Ordering::Relaxed).to_string());
        counts.collect::<Vec<_>>().join(",")
    }
}

/// cladefs: what the device's requests took, and what waited on its seals: Fxfs waits on the device
/// in `block_on`, which the guest counts as idle, not iowait, so that nothing else tells them
/// apart (TASK-91.7).
#[derive(Default)]
pub struct DeviceStats {
    /// Reads, writes and commits, from their submission to their end.
    pub reads: Timed,
    pub read_bytes: AtomicU64,
    pub writes: Timed,
    pub write_bytes: AtomicU64,
    pub commits: Timed,
    pub uploaded_commits: AtomicU64,
    /// Seals begun, from asking to begin, waiting for another seal, the writes in flight and the
    /// window's writes, to beginning.
    pub seal_waits: Timed,
    /// Seals, from beginning to ending: what they held the writes and the window's writes off for.
    pub seals: Timed,
    /// Writes a seal held off, and for how long.
    pub writes_held: Timed,
}

/// What the filesystem's DAX needs of its device, apart from Fxfs: the device, which C uses.
#[derive(Clone)]
pub struct Dax {
    device: NonNull<ffi::Device>,
}

// SAFETY: The device's gate and requests work from any thread.
unsafe impl Send for Dax {}
// SAFETY: As above.
unsafe impl Sync for Dax {}

impl Dax {
    /// The device, as C has it: `struct cladefs_device`, while the filesystem is mounted.
    pub fn device(&self) -> *mut c_void {
        self.device.as_ptr().cast()
    }
}

/// A seal in progress, through the device's gate: it ends as this drops.
struct Seal<'a> {
    device: NonNull<ffi::Device>,
    open: Arc<OpenExtents>,
    /// The writes' gate, closed while the seal is.
    writes: Arc<Gate>,
    /// When it began, counted as it ends in `stats`.
    began: Instant,
    stats: Arc<DeviceStats>,
    /// One seal at a time: the gate would block the thread polling the one in progress.
    _one: futures::lock::MutexGuard<'a, ()>,
}

/// What seals the device's open extents ([`Seal`]): its parts the device and its `Freezer` share.
#[derive(Clone)]
struct Sealer {
    device: NonNull<ffi::Device>,
    open: Arc<OpenExtents>,
    /// Held by the seal in progress.
    sealing: Arc<futures::lock::Mutex<()>>,
    /// What the writes that seal nothing pass, from their submission to their end, while no seal is
    /// in progress.
    writes: Arc<Gate>,
    /// cladefs: the device's (`DeviceStats`).
    stats: Arc<DeviceStats>,
}

// SAFETY: The device's gate and requests work from any thread.
unsafe impl Send for Sealer {}
// SAFETY: As above.
unsafe impl Sync for Sealer {}

// SAFETY: A seal ends on any thread.
unsafe impl Send for Seal<'_> {}

impl<'a> Seal<'a> {
    /// Waits for another seal to end and for writes in flight, and keeps new ones out until it
    /// ends, around a request that seals the extents open, which then are not; the device's seal
    /// count tells the DAX window of it (`cladefs_device_seal_begin`). The device applies a request
    /// in flight while a barrier is on either side of it (doc-4), and a write's several requests on
    /// both: those after it failed on the extent it sealed, as the write's first opened it
    /// (TASK-91.1).
    async fn begin(device: &'a ExtentDevice) -> Self {
        Self::begin_with(&device.sealer).await
    }

    async fn begin_with(sealer: &'a Sealer) -> Self {
        let asked = Instant::now();
        let one = sealer.sealing.lock().await;
        sealer.writes.close().await;
        // SAFETY: The device is bound while the filesystem is mounted.
        unsafe { ffi::cladefs_device_seal_begin(sealer.device.as_ptr()) };
        sealer.open.seal();
        sealer.stats.seal_waits.add(asked);
        Self {
            device: sealer.device,
            open: sealer.open.clone(),
            writes: sealer.writes.clone(),
            began: Instant::now(),
            stats: sealer.stats.clone(),
            _one: one,
        }
    }
}

impl Drop for Seal<'_> {
    /// Ends the seal. Extents minted meanwhile may be sealed too, if a request reached them before
    /// the one that sealed: none is known to be open.
    fn drop(&mut self) {
        self.open.seal();
        // SAFETY: `begin` began the seal.
        unsafe { ffi::cladefs_device_seal_end(self.device.as_ptr()) };
        self.writes.open();
        self.stats.seals.add(self.began);
    }
}

// SAFETY: The driver's device takes requests from any thread.
unsafe impl Send for ExtentDevice {}
// SAFETY: As above.
unsafe impl Sync for ExtentDevice {}

impl ExtentDevice {
    /// The device tagged `tag`, if there is one.
    pub async fn find(tag: &[u8]) -> Result<Self, Error> {
        let mut info = ffi::Info::default();
        // SAFETY: `tag` and `info` are live for the call.
        let device = unsafe {
            ffi::cladefs_device_find(tag.as_ptr() as *const c_char, tag.len(), &mut info)
        };
        let device = NonNull::new(device).ok_or_else(|| {
            anyhow!(FxfsError::NotFound)
                .context(format!("no extent store tagged {:?}", String::from_utf8_lossy(tag)))
        })?;
        let block_size = info.block_size as usize;
        let open: Arc<OpenExtents> = Arc::default();
        let this = Self {
            device,
            info,
            capacity: Arc::default(),
            allocator: TransferBudget::new(block_size, TRANSFER_BUDGET),
            open: open.clone(),
            sealer: Sealer {
                device,
                open,
                sealing: Arc::default(),
                writes: Arc::default(),
                stats: Arc::default(),
            },
            uploading: Arc::default(),
            gate: Arc::default(),
            cell: Arc::new(AtomicU64::new(info.cell)),
            freeze_epoch: Arc::default(),
            writes_nothing: false,
        };
        // Synchronize the host's frozen state to unfrozen on open: if a previous unmount's final
        // thaw failed and closed the filesystem anyway, the host may still consider the device
        // frozen. Clearing it here (or failing open if the device refuses) ensures an active
        // mounted filesystem can never coexist with a stale host frozen flag (hotbed review 92).
        if this.info.flags & DEVICE_FREEZE != 0 {
            let thawed = op(T_FREEZE, 0, None, 0, std::ptr::null_mut(), 0);
            call(this.device, thawed, None).await?;
        }
        let info = this.info().await?;
        this.capacity.store(info.capacity, Ordering::Release);
        // The cell, as the device says it now: the configuration the driver read as it bound
        // the device says the cell its VM had then, which a VM restored from a
        // snapshot doesn't have (TASK-39.1).
        if this.info.flags & DEVICE_FREEZE != 0 {
            this.cell.store(info.cell, Ordering::Release);
        }
        Ok(this)
    }

    /// cladefs: the device, for a filesystem mounted on it read-only, which writes nothing: it
    /// commits nothing either, as it flushes or closes. `Filesystem::open` decides it
    /// (TASK-160.26).
    pub fn writing_nothing(mut self) -> Self {
        self.writes_nothing = true;
        self
    }

    /// how many bytes the cell holds at most.
    pub fn capacity(&self) -> u64 {
        self.capacity.load(Ordering::Acquire)
    }

    /// cladefs: what freezes the device with its filesystem, and thaws it.
    pub fn freezer(&self) -> Freezer {
        Freezer {
            sealer: self.sealer.clone(),
            freeze: self.info.flags & DEVICE_FREEZE != 0,
            writes_nothing: self.writes_nothing,
            gate: self.gate.clone(),
            cell: self.cell.clone(),
            freeze_epoch: self.freeze_epoch.clone(),
        }
    }

    /// cladefs: what resizes the device while the filesystem is mounted.
    pub fn resizer(&self) -> Resizer {
        Resizer { device: self.device, capacity: self.capacity.clone() }
    }

    /// What the filesystem's DAX needs of the device.
    pub fn dax(&self) -> Dax {
        Dax { device: self.device }
    }

    /// cladefs: what the device's requests took, and what waited on its seals.
    pub fn stats(&self) -> Arc<DeviceStats> {
        self.sealer.stats.clone()
    }

    /// What makes the device's commits uploaded.
    pub fn uploading(&self) -> Uploading {
        Uploading(self.uploading.clone())
    }

    /// Whether the cell holds nothing yet: no root, so no filesystem.
    pub async fn is_empty(&self) -> Result<bool, Error> {
        Ok(self.root().await?.is_empty())
    }

    /// Submits `op`, whose data must stay until the returned request is done.
    fn submit<'a>(&self, op: ffi::Op) -> Result<Request<'a>, Error> {
        submit(self.device, op)
    }

    /// Submits `op`, and returns a future of the device completing it, which `op`'s data must
    /// outlive.
    fn call<'a>(
        &self,
        op: ffi::Op,
        extent: Option<ExtentId>,
    ) -> impl Future<Output = Result<(), Error>> + Send + 'a {
        call(self.device, op, extent)
    }

    async fn info(&self) -> Result<InfoReply, Error> {
        info(self.device).await
    }

    /// Commits, setting the root to `root` if given: uploaded if `uploaded`, or if a sync wanting
    /// that is in progress (`Uploading`).
    async fn commit(&self, root: Option<&[u8]>, uploaded: bool) -> Result<(), Error> {
        let root = root.map(|root| self.root_to_send(root)).transpose()?;
        let _seal = Seal::begin(self).await;
        self.commit_sealed(root, uploaded).await
    }

    /// Commits, in a seal, setting the root to `root` if given (`root_to_send`), uploaded if
    /// `uploaded` or if a sync wanting that is in progress.
    async fn commit_sealed(&self, root: Option<Vec<u8>>, uploaded: bool) -> Result<(), Error> {
        let uploaded = self.uploaded(uploaded);
        let mut flags = if uploaded { COMMIT_UPLOADED } else { 0 };
        let (data, len) = match &root {
            Some(root) => {
                flags |= COMMIT_ROOT;
                (root.as_ptr() as *mut c_void, root.len() as u32)
            }
            None => (std::ptr::null_mut(), 0),
        };
        let began = Instant::now();
        let committed = self.call(op(T_COMMIT, flags, None, 0, data, len), None).await;
        self.count_commit(began, uploaded);
        committed
    }

    /// `root`, as the device reads it, which a commit sets: in memory the kernel allocated, and no
    /// larger than the device's roots.
    fn root_to_send(&self, root: &[u8]) -> Result<Vec<u8>, Error> {
        if root.len() > self.info.max_root as usize {
            return Err(anyhow!(FxfsError::TooBig).context("the root is too large"));
        }
        Ok(root.to_vec())
    }

    /// Logs a free of `extent` if it is open: something uses it (TASK-121).
    fn check_free(&self, extent: ExtentId) {
        if self.open.contains(extent) {
            log::error!("cladefs: freeing {extent:?}, open since the last seal (TASK-121)");
        }
    }

    /// cladefs: counts a commit, which began at `began`, uploaded if `uploaded` (`DeviceStats`).
    fn count_commit(&self, began: Instant, uploaded: bool) {
        self.sealer.stats.commits.add(began);
        if uploaded {
            self.sealer.stats.uploaded_commits.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Whether a commit is uploaded: if `uploaded`, or a sync wanting that is in progress
    /// (`Uploading`).
    fn uploaded(&self, uploaded: bool) -> bool {
        uploaded || self.uploading.load(Ordering::SeqCst) > 0
    }

    /// The device's requests for `len` bytes at `offset` in `extent`, from memory at `addr`: as
    /// many as moving them takes.
    fn io_requests<'a>(
        &self,
        type_: u32,
        mut flags: u32,
        extent: ExtentId,
        offset: u64,
        addr: *mut u8,
        len: usize,
    ) -> Result<Vec<Request<'a>>, Error> {
        let max_io = self.info.max_io as usize;
        let mut requests = Vec::with_capacity(len.div_ceil(max_io));
        let mut done = 0;
        while done < len {
            let chunk = (len - done).min(max_io);
            // SAFETY: Within the caller's buffer.
            let data = unsafe { addr.add(done) } as *mut c_void;
            requests.push(self.submit(op(
                type_,
                flags,
                Some(extent),
                offset + done as u64,
                data,
                chunk as u32,
            ))?);
            // Only the first of a write's requests follows a barrier.
            flags = 0;
            done += chunk;
        }
        Ok(requests)
    }

    /// Waits for `requests`, the device's for an operation on `extent`.
    async fn finish(requests: Vec<Request<'_>>, extent: ExtentId) -> Result<(), Error> {
        try_join_all(requests.into_iter().map(|request| async move {
            match request.await {
                0 => Ok(()),
                status => Err(errno_error(status, Some(extent))),
            }
        }))
        .await?;
        Ok(())
    }
}

/// Submits `op` to `device`, whose data must stay until the returned request is done.
fn submit<'a>(device: NonNull<ffi::Device>, op: ffi::Op) -> Result<Request<'a>, Error> {
    let completion = Arc::new(Completion {
        status: AtomicI32::new(0),
        done: AtomicBool::new(false),
        waker: AtomicWaker::new(),
    });
    let arg = Arc::into_raw(completion.clone()) as *mut c_void;
    // SAFETY: The device is bound while the filesystem is mounted, and `op` and its data stay
    // until the device is done, as the request's future waits for that.
    let ret = unsafe { ffi::cladefs_device_submit(device.as_ptr(), &op, complete, arg) };
    if ret != 0 {
        // SAFETY: The device won't call `complete`, which would have taken `arg` back.
        drop(unsafe { Arc::from_raw(arg as *const Completion) });
        return Err(errno_error(ret, None));
    }
    Ok(Request { completion, _data: PhantomData })
}

/// Submits `op` to `device`, and returns a future of the device completing it, which `op`'s data
/// must outlive.
fn call<'a>(
    device: NonNull<ffi::Device>,
    op: ffi::Op,
    extent: Option<ExtentId>,
) -> impl Future<Output = Result<(), Error>> + Send + 'a {
    let request = submit(device, op);
    async move {
        match request?.await {
            0 => Ok(()),
            status => Err(errno_error(status, extent)),
        }
    }
}

/// cladefs: resizes the device while the filesystem is mounted, as the host resizes its cell: what
/// the device's configuration says the cell's capacity is, and the shrink the guest is asked to
/// take; the device's capacity, which its block count follows; and the guest's answer to a shrink.
pub struct Resizer {
    device: NonNull<ffi::Device>,
    capacity: Arc<AtomicU64>,
}

// SAFETY: The device's requests and configuration work from any thread.
unsafe impl Send for Resizer {}
// SAFETY: As above.
unsafe impl Sync for Resizer {}

impl Resizer {
    /// The cell's capacity, and the shrink the guest is asked to take, or 0, as the device's
    /// configuration says: none if the device says neither.
    pub fn configured(&self) -> Option<(u64, u64)> {
        let (mut capacity, mut asked) = (0, 0);
        // SAFETY: The device is bound while the filesystem is mounted.
        let ret = unsafe {
            ffi::cladefs_device_capacity(self.device.as_ptr(), &mut capacity, &mut asked)
        };
        (ret == 0).then_some((capacity, asked))
    }

    /// The device's capacity.
    pub fn capacity(&self) -> u64 {
        self.capacity.load(Ordering::Acquire)
    }

    pub fn set_capacity(&self, capacity: u64) {
        self.capacity.store(capacity, Ordering::Release);
    }

    /// Answers the host's asking the guest to shrink to `capacity` bytes: whether it took it.
    pub async fn answer(&self, capacity: u64, took: bool) -> Result<(), Error> {
        let flags = if took { RESIZED_TOOK } else { 0 };
        call(self.device, op(T_RESIZED, flags, None, capacity, std::ptr::null_mut(), 0), None).await
    }
}

/// What the cell holds (`INFO`).
fn info(device: NonNull<ffi::Device>) -> impl Future<Output = Result<InfoReply, Error>> + Send {
    let mut reply = Box::new(InfoReply::default());
    let data = &mut *reply as *mut InfoReply as *mut c_void;
    let called = call(device, op(T_INFO, 0, None, 0, data, size_of::<InfoReply>() as u32), None);
    async move {
        called.await?;
        Ok(info_reply(&reply))
    }
}

/// `reply`, in the CPU's byte order.
fn info_reply(reply: &InfoReply) -> InfoReply {
    InfoReply {
        capacity: u64::from_le(reply.capacity),
        used: u64::from_le(reply.used),
        available: u64::from_le(reply.available),
        next_sequence: u64::from_le(reply.next_sequence),
        sequence_floor: u64::from_le(reply.sequence_floor),
        cell: u64::from_le(reply.cell),
    }
}

/// cladefs: what freezes the device with its filesystem (`Filesystem::freeze`), as a snapshot of
/// the VM needs it, returning a [`FrozenDevice`] guard that owns the closed device gate until
/// thawed (`TASK-39.1`).
pub struct Freezer {
    sealer: Sealer,
    /// Whether the device takes FREEZE, and INFO says the cell.
    freeze: bool,
    /// Whether its filesystem writes nothing, which leaves nothing to seal.
    writes_nothing: bool,
    gate: Arc<Gate>,
    cell: Arc<AtomicU64>,
    freeze_epoch: Arc<AtomicU64>,
}

// SAFETY: The device's requests work from any thread.
unsafe impl Send for Freezer {}
// SAFETY: As above.
unsafe impl Sync for Freezer {}

/// cladefs: linear guard proving the extent device is frozen — its write/free/commit gate is
/// closed, open extents were sealed and uploaded (when writable), and the host device was told
/// `T_FREEZE(FREEZE_FROZEN)` (when supported). Owned by `Filesystem`'s single freeze-thaw state
/// machine so the device gate can never drift out of sync with filesystem freeze state.
///
/// Consuming this guard via [`FrozenDevice::unfreeze`] is the sole path that sends `T_FREEZE(0)`,
/// refreshes the cell ID, runs the caller's cell update while the gate is still closed, and
/// reopens the gate. Dropping it without unfreezing still reopens the gate so callers cannot
/// deadlock.
pub struct FrozenDevice {
    sealer: Sealer,
    freeze: bool,
    gate: Option<Arc<Gate>>,
    cell: Arc<AtomicU64>,
    freeze_epoch: Arc<AtomicU64>,
}

impl Freezer {
    /// Closes the device to writes, frees and commits, once those in progress end, seals what is
    /// open, extents minted ahead of writes such as a staging extent, and a write that reached an
    /// extent after the last seal, which no one knows to be open, as the next barrier would, and
    /// tells the device: nothing is open on it until it thaws ([`FrozenDevice::unfreeze`]).
    pub async fn freeze(&self) -> Result<FrozenDevice, Error> {
        self.gate.close().await;
        // Held in the guard at once so any error or cancellation reopens the gate on drop.
        let guard = FrozenDevice {
            sealer: self.sealer.clone(),
            freeze: self.freeze,
            gate: Some(self.gate.clone()),
            cell: self.cell.clone(),
            freeze_epoch: self.freeze_epoch.clone(),
        };
        let device = self.sealer.device;
        if !self.writes_nothing {
            let _seal = Seal::begin_with(&self.sealer).await;
            let commit = op(T_COMMIT, COMMIT_UPLOADED, None, 0, std::ptr::null_mut(), 0);
            call(device, commit, None).await?;
        }
        if self.freeze {
            let frozen = op(T_FREEZE, FREEZE_FROZEN, None, 0, std::ptr::null_mut(), 0);
            call(device, frozen, None).await?;
        }
        Ok(guard)
    }
}

impl FrozenDevice {
    /// Tells the device the filesystem thaws, refreshes its cell (which is its own in a VM
    /// restored from a snapshot), invokes `on_cell` with the updated cell while the gate is still
    /// closed, and then opens the device to writes, frees and commits again. Its capacity, which
    /// may differ too, is for the filesystem to take (`resize`), which compares it with the
    /// device's and grows the allocator with it (TASK-79.52).
    ///
    /// On failure, returns `self` unchanged with the gate still closed so the caller can retry.
    pub async fn unfreeze(mut self, on_cell: impl FnOnce(u64)) -> Result<(), (Self, Error)> {
        if self.freeze {
            let device = self.sealer.device;
            let thawed = op(T_FREEZE, 0, None, 0, std::ptr::null_mut(), 0);
            if let Err(error) = call(device, thawed, None).await {
                return Err((self, error));
            }
            let info = match info(device).await {
                Ok(info) => info,
                Err(error) => return Err((self, error)),
            };
            self.cell.store(info.cell, Ordering::Release);
        }
        let cell = self.cell.load(Ordering::Acquire);
        on_cell(cell);
        self.freeze_epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(gate) = self.gate.take() {
            gate.open();
        }
        Ok(())
    }
}

impl Drop for FrozenDevice {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            gate.open();
        }
    }
}

/// An operation of the device's.
fn op(
    type_: u32,
    flags: u32,
    extent: Option<ExtentId>,
    offset: u64,
    data: *mut c_void,
    len: u32,
) -> ffi::Op {
    let extent = extent.unwrap_or_default();
    ffi::Op {
        type_,
        flags,
        cell: extent.cell,
        sequence: extent.sequence,
        offset,
        data,
        len,
        root_len: 0,
        root: std::ptr::null_mut(),
    }
}

/// A request the device failed with `errno`, on `extent` if it names one.
#[derive(Debug)]
struct DeviceError {
    errno: c_int,
    extent: Option<ExtentId>,
}

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the extent store failed with errno {}", self.errno)?;
        match self.extent {
            Some(extent) => write!(f, " on {extent:?}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for DeviceError {}

/// Whether `error` is the device's saying that its cell is held elsewhere now, as a later placement
/// holds it (ESTALE, TASK-39.7): an errno the guest gives as it is.
pub(crate) fn is_stale(error: &(dyn std::error::Error + 'static)) -> bool {
    error.downcast_ref::<DeviceError>().is_some_and(|error| error.errno == ESTALE)
}

/// The error of a request the device failed with `status`, a -errno, on `extent` if it names one.
fn errno_error(status: c_int, extent: Option<ExtentId>) -> Error {
    match (-status, extent) {
        (ENOENT, Some(extent)) => NoExtent(extent).into(),
        (ENOSPC, _) => anyhow!(FxfsError::NoSpace),
        (EROFS, _) => anyhow!(FxfsError::ReadOnlyFilesystem),
        // cladefs: ENOMEM as ENOMEM, not an I/O error (fxfs_posix::device_error, TASK-44.15).
        (errno, extent) => {
            fxfs_posix::device_error(Errno::from_raw(errno), DeviceError { errno, extent }.into())
        }
    }
}

#[async_trait]
impl Device for ExtentDevice {
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
        self.allocator.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        self.info.block_size
    }

    fn block_count(&self) -> u64 {
        self.capacity() / self.info.block_size as u64
    }

    fn max_extent(&self) -> u64 {
        self.info.max_extent
    }

    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        mut buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        let (addr, len) = (buffer.as_mut_ptr(), buffer.len());
        let began = Instant::now();
        let requests = self.io_requests(T_READ, 0, extent, offset, addr, len)?;
        let read = Self::finish(requests, extent).await;
        self.sealer.stats.reads.add(began);
        self.sealer.stats.read_bytes.fetch_add(len as u64, Ordering::Relaxed);
        read
    }

    async fn write_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'_>,
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error> {
        let _passage = self.gate.pass().await;
        let barrier = write_opts.flags.contains(WriteFlags::PRE_BARRIER);
        let commit = write_opts.flags.contains(WriteFlags::POST_BARRIER);
        // cladefs: the root the commit sets, if any (TASK-153.13).
        let root = write_opts.root.map(|root| self.root_to_send(root)).transpose()?;
        // A write with a barrier is a seal, and seals what came before it; one a commit follows
        // seals its own extent too. Another holds seals off until it ends (`Seal`).
        let seal = if barrier || commit { Some(Seal::begin(self).await) } else { None };
        let _writing = match &seal {
            Some(_) => None,
            None => Some(self.sealer.writes.pass_held(Some(&self.sealer.stats.writes_held)).await),
        };
        // The device only reads the buffer.
        let (addr, len) = (buffer.as_ptr() as *mut u8, buffer.len());
        let mut flags = if barrier { WRITE_BARRIER } else { 0 };
        // The commit in the write's one request, where the device takes it: else after it.
        let in_one = commit
            && self.info.flags & DEVICE_WRITE_COMMIT != 0
            && len <= self.info.max_io as usize;
        if in_one {
            flags |= WRITE_COMMIT | if self.uploaded(false) { WRITE_UPLOADED } else { 0 };
        }
        let began = Instant::now();
        let requests = match root.as_ref().filter(|_| in_one) {
            // cladefs: the write's one request, whose commit sets the root (`WRITE_ROOT`).
            Some(root) => {
                let data = addr as *mut c_void;
                let mut write =
                    op(T_WRITE, flags | WRITE_ROOT, Some(extent), offset, data, len as u32);
                (write.root, write.root_len) = (root.as_ptr() as *mut c_void, root.len() as u32);
                vec![self.submit(write)?]
            }
            None => self.io_requests(T_WRITE, flags, extent, offset, addr, len)?,
        };
        let finished = Self::finish(requests, extent).await;
        self.sealer.stats.writes.add(began);
        self.sealer.stats.write_bytes.fetch_add(len as u64, Ordering::Relaxed);
        let written = match finished {
            // The device refuses writes to extents sealed or of other cells alike.
            Err(error) if error.downcast_ref::<DeviceError>().is_some_and(|e| e.errno == EPERM) => {
                Err(if extent.cell == self.cell() {
                    SealedExtent(extent).into()
                } else {
                    OtherCell(extent).into()
                })
            }
            result => result,
        };
        written?;
        // The commit in its one request, counted with the others.
        if in_one {
            self.count_commit(began, flags & WRITE_UPLOADED != 0);
        }
        if commit && !in_one {
            self.commit_sealed(root, false).await?;
        }
        Ok(())
    }

    fn cell(&self) -> u64 {
        self.cell.load(Ordering::Acquire)
    }

    async fn next_sequence(&self) -> Result<u64, Error> {
        Ok(self.info().await?.next_sequence)
    }

    async fn sequence_floor(&self) -> Result<u64, Error> {
        Ok(self.info().await?.sequence_floor)
    }

    async fn free(&self, extent: ExtentId) -> Result<(), Error> {
        let _passage = self.gate.pass().await;
        self.check_free(extent);
        self.call(op(T_FREE, 0, Some(extent), 0, std::ptr::null_mut(), 0), Some(extent)).await
    }

    /// cladefs: a flush's dead extents in as few requests as the device takes (`FREE_MANY`,
    /// TASK-41), one at a time: each request a round trip, which nested virtualization makes dear,
    /// and which the device's servers, shared with the syncs, serve one of at a time. A request
    /// that fails fails its extents, which the allocator tries again: freeing one freed does
    /// nothing.
    async fn free_extents(&self, extents: &[ExtentId]) -> Vec<Result<(), Error>> {
        if self.info.flags & DEVICE_FREE_MANY == 0 {
            return futures::future::join_all(extents.iter().map(|extent| self.free(*extent)))
                .await;
        }
        let _passage = self.gate.pass().await;
        extents.iter().for_each(|extent| self.check_free(*extent));
        let mut results = Vec::with_capacity(extents.len());
        for batch in extents.chunks(FREE_MANY_MAX) {
            let (first, rest) = batch.split_first().expect("chunks aren't empty");
            // The rest, as `struct virtio_extent_id`s, in memory the kernel allocated.
            let mut data: Vec<u8> = rest
                .iter()
                .flat_map(|extent| {
                    extent.cell.to_le_bytes().into_iter().chain(extent.sequence.to_le_bytes())
                })
                .collect();
            let (flags, ptr) = match rest.is_empty() {
                true => (0, std::ptr::null_mut()),
                false => (FREE_MANY, data.as_mut_ptr() as *mut c_void),
            };
            let freed = self
                .call(op(T_FREE, flags, Some(*first), 0, ptr, data.len() as u32), Some(*first))
                .await;
            drop(data);
            match freed {
                Ok(()) => results.extend(batch.iter().map(|_| Ok(()))),
                Err(error) => {
                    let error = format!("{error:#}");
                    results.extend(batch.iter().map(|_| Err(anyhow!("{error}"))));
                }
            }
        }
        results
    }

    fn is_open(&self, extent: ExtentId) -> bool {
        self.open.contains(extent)
    }

    fn opened(&self, extent: ExtentId) {
        self.open.minted(extent);
    }

    async fn root(&self) -> Result<Vec<u8>, Error> {
        // The root, and its length after it, as `struct virtio_extent_root_len`.
        let max_root = self.info.max_root as usize;
        let mut buf = vec![0u8; max_root + 8];
        let data = buf.as_mut_ptr() as *mut c_void;
        self.call(op(T_ROOT, 0, None, 0, data, buf.len() as u32), None).await?;
        let len = u32::from_le_bytes(buf[max_root..max_root + 4].try_into().unwrap()) as usize;
        if len > max_root {
            return Err(anyhow!(FxfsError::Inconsistent).context("the root's length is too large"));
        }
        buf.truncate(len);
        Ok(buf)
    }

    /// cladefs: ordered, as the device's other commits, uploaded only while a sync wants it: each
    /// journal compaction ends in one, and uploaded, its seal held the guest's fsyncs and writes
    /// for as long as the bucket's uploads took (TASK-91.2). A crash keeps a prefix of the
    /// commits (doc-4), the root with what came before it, or neither.
    async fn commit_root(&self, root: &[u8]) -> Result<(), Error> {
        let _passage = self.gate.pass().await;
        self.commit(Some(root), false).await
    }

    async fn close(&self) -> Result<(), Error> {
        // A filesystem mounted read-only commits nothing, as it wrote nothing.
        if self.writes_nothing {
            return Ok(());
        }
        let _passage = self.gate.pass().await;
        self.commit(None, true).await
    }

    async fn flush(&self) -> Result<(), Error> {
        if self.writes_nothing {
            return Ok(());
        }
        let _passage = self.gate.pass().await;
        self.commit(None, false).await
    }

    fn is_read_only(&self) -> bool {
        self.writes_nothing
    }

    /// cladefs: the extent store commits all completed writes atomically at `COMMIT`
    /// (`local_cell`, doc-4, board 7537), so Fxfs needs no `PRE_BARRIER` before journal writes.
    fn atomic_commits(&self) -> bool {
        true
    }

    /// cladefs: with `F_GRANT`, the filesystem holds a grant of the host's before it writes
    /// (board 14982).
    fn grants(&self) -> bool {
        self.info.flags & DEVICE_GRANT != 0
    }

    /// cladefs: `RESERVE`, the grant asked for, whole: passes the freeze gate so no `RESERVE` is
    /// sent while frozen, and rejects stale calls that waited across a freeze/thaw cycle (board
    /// 14982, hotbed review 253). Its `ENOSPC` is the host's having no room for it, the grant as
    /// it was.
    async fn grant(&self, ceiling: u64) -> Result<(), Error> {
        if self.writes_nothing {
            return Ok(());
        }
        let epoch = self.freeze_epoch.load(Ordering::Acquire);
        let _passage = self.gate.pass().await;
        if self.freeze_epoch.load(Ordering::Acquire) != epoch {
            return Err(storage_device::NoRoom(ceiling).into());
        }
        let reserve = op(T_RESERVE, 0, None, ceiling, std::ptr::null_mut(), 0);
        match call(self.device, reserve, None).await {
            Err(error) if error.downcast_ref::<FxfsError>() == Some(&FxfsError::NoSpace) => {
                Err(storage_device::NoRoom(ceiling).into())
            }
            granted => granted,
        }
    }
}

impl Drop for ExtentDevice {
    fn drop(&mut self) {
        // SAFETY: `find` found it, and nothing uses it any more.
        unsafe { ffi::cladefs_device_put(self.device.as_ptr()) };
    }
}
