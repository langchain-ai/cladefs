// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a read-only kernel block device served by this process through Linux's ublk (board
//! 15893): `/dev/ublkbN`, whose reads the kernel hands to a queue of requests this process takes
//! from `/dev/ublkcN` over io_uring, and answers ([`Device`]). What it reads is a [`Source`]'s, a
//! mounted disk's version (`crate::mounted`).
//!
//! - **Control.** A device is added, given its parameters, started, stopped and deleted with
//!   commands to `/dev/ublk-control`, each an io_uring `URING_CMD` of its own ring ([`control`]).
//!   A host with no ublk (no `/dev/ublk-control`) mounts nothing: `ENOTSUP`, never a slower path.
//! - **One queue, one thread.** The kernel takes a queue's commands from one thread alone, the
//!   one that fetched its first request (6.9's `ubq_daemon`), so each device has a thread of its
//!   own running its queue ([`Queue`]): it takes requests, starts each read on the daemon's
//!   runtime, and answers each once its read is done, copying the data into the request with
//!   `pwrite` on `/dev/ublkcN` (`UBLK_F_USER_COPY`), so that no buffer of the queue outlives its
//!   request. A read's data is the queue's for as long as it is in flight alone: at most
//!   [`DEPTH`] reads of [`MAX_IO_BYTES`] each. A thread a mounted disk, as hosts mount few
//!   (hotbed question 684).
//! - **Read only.** The device says it is read-only (`UBLK_ATTR_READ_ONLY`): a write, a discard
//!   that reaches it anyway fails (`EROFS`), a flush has nothing to do.
//! - **Stopping** ([`Device::stop`]) fails what is in flight and what comes after (`EIO`) once
//!   begun, so that nothing a read waits for (object storage out of reach) holds it: the kernel's
//!   `STOP_DEV` takes the disk away once its requests are answered; the queue's thread then
//!   leaves, its ring closed, which cancels its fetches; and `DEL_DEV` frees the device once
//!   nothing has its character device open.
//! - **Leftovers.** A device whose process is gone (a daemon killed) is stopped by the kernel, but
//!   stays until deleted: [`sweep`] deletes those this daemon's kind made ([`MAGIC`]) whose
//!   process is gone, before the daemon's first mount.

use cladefs_core::Errno;
use io_uring::{IoUring, cqueue, opcode, squeue, types};
use std::fs::File;
use std::future::Future;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use zerocopy::IntoBytes;

/// Linux's ublk control device: what has a host serve ublk devices.
pub(crate) const CONTROL: &str = "/dev/ublk-control";

/// Requests in flight a device takes at once: its queue's depth.
pub(crate) const DEPTH: u16 = 64;

/// The most bytes a request reads.
pub(crate) const MAX_IO_BYTES: u32 = 512 << 10;

/// What a device made by a cladefs daemon says it is, in the field of its info the kernel keeps
/// for its server (`ublksrv_flags`): "CLADEUBL", so that [`sweep`] deletes no other server's.
pub(crate) const MAGIC: u64 = u64::from_le_bytes(*b"CLADEUBL");

/// The bytes of a sector, which requests are counted in.
const SECTOR: u64 = 512;

/// Linux's `include/uapi/linux/ublk_cmd.h`, as of 6.9: what this module uses of it.
mod sys {
    use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

    /// `_IOC(dir, 'u', nr, size)`, as asm-generic encodes it (x86-64, arm64).
    const fn ioc(dir: u32, nr: u32, size: usize) -> u32 {
        (dir << 30) | ((size as u32) << 16) | ((b'u' as u32) << 8) | nr
    }
    const READ: u32 = 2;
    const WRITE: u32 = 1;
    const CTRL: usize = size_of::<CtrlCmd>();
    const IO: usize = size_of::<IoCmd>();

    pub const U_CMD_GET_DEV_INFO: u32 = ioc(READ, 0x02, CTRL);
    pub const U_CMD_ADD_DEV: u32 = ioc(READ | WRITE, 0x04, CTRL);
    pub const U_CMD_DEL_DEV: u32 = ioc(READ | WRITE, 0x05, CTRL);
    pub const U_CMD_START_DEV: u32 = ioc(READ | WRITE, 0x06, CTRL);
    pub const U_CMD_STOP_DEV: u32 = ioc(READ | WRITE, 0x07, CTRL);
    pub const U_CMD_SET_PARAMS: u32 = ioc(READ | WRITE, 0x08, CTRL);
    pub const U_IO_FETCH_REQ: u32 = ioc(READ | WRITE, 0x20, IO);
    pub const U_IO_COMMIT_AND_FETCH_REQ: u32 = ioc(READ | WRITE, 0x21, IO);

    /// A request taken, in a fetch's completion.
    pub const IO_RES_OK: i32 = 0;
    /// The queue is going: no request will come for the tag.
    pub const IO_RES_ABORT: i32 = -libc::ENODEV;

    /// Where a request's data is read and written on `/dev/ublkcN` with `UBLK_F_USER_COPY`: past
    /// this, its queue's, its tag's, and the byte's offset in it.
    pub const IO_BUF_OFFSET: u64 = 0x8000_0000;
    pub const IO_BUF_BITS: u32 = 25;
    pub const TAG_OFF: u32 = IO_BUF_BITS;
    pub const TAG_BITS: u32 = 16;
    pub const QID_OFF: u32 = TAG_OFF + TAG_BITS;

    /// Where the data of queue `q_id`'s request `tag` starts on `/dev/ublkcN`.
    pub const fn io_buf(q_id: u16, tag: u16) -> u64 {
        IO_BUF_OFFSET + ((q_id as u64) << QID_OFF) + ((tag as u64) << TAG_OFF)
    }

    pub const F_CMD_IOCTL_ENCODE: u64 = 1 << 6;
    pub const F_USER_COPY: u64 = 1 << 7;

    pub const ATTR_READ_ONLY: u32 = 1 << 0;
    pub const PARAM_TYPE_BASIC: u32 = 1 << 0;

    pub const IO_OP_READ: u32 = 0;
    pub const IO_OP_WRITE: u32 = 1;
    pub const IO_OP_FLUSH: u32 = 2;
    pub const IO_OP_DISCARD: u32 = 3;
    pub const IO_OP_WRITE_SAME: u32 = 4;
    pub const IO_OP_WRITE_ZEROES: u32 = 5;

    /// `struct ublksrv_ctrl_cmd`: a control command, in its SQE's command bytes.
    #[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
    #[repr(C)]
    pub struct CtrlCmd {
        pub dev_id: u32,
        pub queue_id: u16,
        pub len: u16,
        pub addr: u64,
        pub data: [u64; 1],
        pub dev_path_len: u16,
        pub pad: u16,
        pub reserved: u32,
    }

    /// `struct ublksrv_ctrl_dev_info`.
    #[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
    #[repr(C)]
    pub struct DevInfo {
        pub nr_hw_queues: u16,
        pub queue_depth: u16,
        pub state: u16,
        pub pad0: u16,
        pub max_io_buf_bytes: u32,
        pub dev_id: u32,
        pub ublksrv_pid: i32,
        pub pad1: u32,
        pub flags: u64,
        pub ublksrv_flags: u64,
        pub owner_uid: u32,
        pub owner_gid: u32,
        pub reserved1: u64,
        pub reserved2: u64,
    }

    /// `struct ublksrv_io_desc`: a request, in the queue's descriptors the kernel maps.
    #[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
    #[repr(C)]
    pub struct IoDesc {
        pub op_flags: u32,
        pub nr_sectors: u32,
        pub start_sector: u64,
        pub addr: u64,
    }

    /// `struct ublksrv_io_cmd`: a fetch, or an answer and a fetch, in its SQE's command bytes.
    #[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
    #[repr(C)]
    pub struct IoCmd {
        pub q_id: u16,
        pub tag: u16,
        pub result: i32,
        pub addr: u64,
    }

    /// `struct ublk_param_basic`.
    #[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
    #[repr(C)]
    pub struct ParamBasic {
        pub attrs: u32,
        pub logical_bs_shift: u8,
        pub physical_bs_shift: u8,
        pub io_opt_shift: u8,
        pub io_min_shift: u8,
        pub max_sectors: u32,
        pub chunk_sectors: u32,
        pub dev_sectors: u64,
        pub virt_boundary_mask: u64,
    }

    /// The head of `struct ublk_params` and its basic parameters, the only ones given: its `len`
    /// says how much of it the kernel reads.
    #[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
    #[repr(C)]
    pub struct Params {
        pub len: u32,
        pub types: u32,
        pub basic: ParamBasic,
    }

    const _: () = assert!(size_of::<CtrlCmd>() == 32);
    const _: () = assert!(size_of::<DevInfo>() == 64);
    const _: () = assert!(size_of::<IoDesc>() == 24);
    const _: () = assert!(size_of::<IoCmd>() == 16);
    const _: () = assert!(size_of::<ParamBasic>() == 32);
    const _: () = assert!(size_of::<Params>() == 40);
}

/// What a device reads: a version's disk image, of [`Source::size`] bytes.
pub(crate) trait Source: Send + Sync + 'static {
    /// Its bytes.
    fn size(&self) -> u64;
    /// The `len` bytes at `offset`, within its size, read: exactly `len` of them.
    fn read(
        self: Arc<Self>,
        offset: u64,
        len: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, Errno>> + Send>>;
}

/// What a device served since it was added.
#[derive(Default)]
pub(crate) struct Served {
    /// Read requests answered with their data.
    pub reads: AtomicU64,
    /// Their bytes.
    pub bytes: AtomicU64,
    /// Requests failed: reads, and requests other than reads.
    pub errors: AtomicU64,
}

/// A device served ([`Device::start`]), until stopped ([`Device::stop`]).
pub(crate) struct Device {
    id: u32,
    /// Its queue's thread's, and what wakes it.
    shared: Arc<Shared>,
    queue: Option<std::thread::JoinHandle<()>>,
    served: Arc<Served>,
}

/// A read done, of a tag's request of a generation, and what it read: answered by the queue.
type Done = (u16, u64, Result<Vec<u8>, Errno>);

/// What a queue's thread shares with the device and its reads.
struct Shared {
    /// Reads done, which the queue answers.
    done: Mutex<Vec<Done>>,
    /// Wakes the queue's thread: an eventfd its ring reads.
    wake: OwnedFd,
    /// Stopping: what is in flight, and what comes, fails.
    stopping: AtomicBool,
    /// Gone: its thread leaves once nothing is in flight.
    leaving: AtomicBool,
}

impl Shared {
    fn wake(&self) {
        let one = 1u64.to_ne_bytes();
        // SAFETY: Writes 8 bytes from `one`, alive, to an eventfd this owns.
        let wrote = unsafe { libc::write(self.wake.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        if wrote != 8 {
            // An eventfd's write fails only past its count's most, which leaves it readable: the
            // queue wakes all the same.
            log::warn!("cladefsd: waking a ublk queue: {}", std::io::Error::last_os_error());
        }
    }
}

/// The path of the block device of the ublk device `id`.
pub(crate) fn block_path(id: u32) -> PathBuf {
    PathBuf::from(format!("/dev/ublkb{id}"))
}

/// The path of the character device of the ublk device `id`, its server's.
fn char_path(id: u32) -> PathBuf {
    PathBuf::from(format!("/dev/ublkc{id}"))
}

/// `err`, an I/O error, as an errno: `EIO` if it says none.
fn errno_of(err: &std::io::Error) -> Errno {
    err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
}

/// The host's ublk control device, open: `ENOTSUP` if the host has none.
fn open_control() -> Result<File, Errno> {
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(CONTROL);
    opened.map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => {
            log::warn!("cladefsd: mounting a disk: {CONTROL} not there: the host has no ublk");
            Errno::ENOTSUP
        }
        _ => {
            log::warn!("cladefsd: opening {CONTROL}: {err}");
            errno_of(&err)
        }
    })
}

/// Control commands, each a `URING_CMD` of `/dev/ublk-control` on a ring of its own, which a
/// command that waits (`START_DEV`, `DEL_DEV`) holds for no other device's.
mod control {
    use super::*;

    /// Sends the command `op` for `cmd` to `control`, blocking until it is answered: what it
    /// answered, or its errno.
    pub(super) fn command(control: &File, op: u32, cmd: sys::CtrlCmd) -> Result<i32, Errno> {
        let mut ring =
            IoUring::<squeue::Entry128, cqueue::Entry>::builder().build(1).map_err(|err| {
                log::warn!("cladefsd: a ublk control ring: {err}");
                errno_of(&err)
            })?;
        let mut bytes = [0u8; 80];
        bytes[..size_of::<sys::CtrlCmd>()].copy_from_slice(cmd.as_bytes());
        let entry = opcode::UringCmd80::new(types::Fd(control.as_raw_fd()), op).cmd(bytes).build();
        // SAFETY: What the command points at (`cmd.addr`) outlives it, as the caller's: this
        // returns only once it is answered.
        unsafe { ring.submission().push(&entry) }.map_err(|_| Errno::EIO)?;
        loop {
            match ring.submit_and_wait(1) {
                Ok(_) => break,
                Err(err) if err.raw_os_error() == Some(libc::EINTR) => continue,
                Err(err) => {
                    log::warn!("cladefsd: a ublk control command {op:#x}: {err}");
                    return Err(errno_of(&err));
                }
            }
        }
        let answered = ring.completion().next().ok_or(Errno::EIO)?.result();
        match answered {
            ..0 => Err(Errno::from_raw(-answered)),
            answered => Ok(answered),
        }
    }

    /// A command of the device `id` with nothing beside it.
    pub(super) fn of(id: u32) -> sys::CtrlCmd {
        sys::CtrlCmd { dev_id: id, queue_id: u16::MAX, ..Default::default() }
    }

    /// Adds a device, whose info `info` says, and returns its info as the kernel made it.
    pub(super) fn add(control: &File, mut info: sys::DevInfo) -> Result<sys::DevInfo, Errno> {
        let cmd = sys::CtrlCmd {
            dev_id: u32::MAX,
            queue_id: u16::MAX,
            len: size_of::<sys::DevInfo>() as u16,
            addr: info.as_mut_bytes().as_mut_ptr() as u64,
            ..Default::default()
        };
        command(control, sys::U_CMD_ADD_DEV, cmd)?;
        Ok(info)
    }

    /// The info of the device `id`.
    pub(super) fn info(control: &File, id: u32) -> Result<sys::DevInfo, Errno> {
        let mut info = sys::DevInfo::default();
        let cmd = sys::CtrlCmd {
            len: size_of::<sys::DevInfo>() as u16,
            addr: info.as_mut_bytes().as_mut_ptr() as u64,
            ..of(id)
        };
        command(control, sys::U_CMD_GET_DEV_INFO, cmd)?;
        Ok(info)
    }

    /// Gives the device `id` its parameters.
    pub(super) fn set_params(control: &File, id: u32, params: sys::Params) -> Result<(), Errno> {
        let cmd = sys::CtrlCmd {
            len: size_of::<sys::Params>() as u16,
            addr: params.as_bytes().as_ptr() as u64,
            ..of(id)
        };
        command(control, sys::U_CMD_SET_PARAMS, cmd).map(drop)
    }

    /// Starts the device `id`, served by this process: once its queue fetched its requests, the
    /// kernel adds its disk, reading it as it does (its partitions), which the queue answers.
    pub(super) fn start(control: &File, id: u32) -> Result<(), Errno> {
        // SAFETY: A plain system call.
        let pid = unsafe { libc::getpid() };
        let cmd = sys::CtrlCmd { data: [pid as u64], ..of(id) };
        command(control, sys::U_CMD_START_DEV, cmd).map(drop)
    }

    /// Stops the device `id`: its disk goes, once the requests it has are answered.
    pub(super) fn stop(control: &File, id: u32) -> Result<(), Errno> {
        command(control, sys::U_CMD_STOP_DEV, of(id)).map(drop)
    }

    /// Deletes the device `id`, once nothing has its character device, or its disk, open.
    pub(super) fn delete(control: &File, id: u32) -> Result<(), Errno> {
        command(control, sys::U_CMD_DEL_DEV, of(id)).map(drop)
    }
}

/// The queue's descriptors of its requests, mapped read-only from `/dev/ublkcN`.
struct Descriptors {
    at: std::ptr::NonNull<sys::IoDesc>,
    bytes: usize,
}

// SAFETY: Read-only memory of the kernel's, read with volatile reads alone.
unsafe impl Send for Descriptors {}

impl Descriptors {
    /// Queue 0's descriptors of `depth` requests on `char_dev`.
    fn map(char_dev: &File, depth: u16) -> Result<Self, Errno> {
        // SAFETY: A plain system call.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let bytes = (usize::from(depth) * size_of::<sys::IoDesc>()).div_ceil(page) * page;
        // SAFETY: Maps `bytes` of the queue's descriptors read-only, at an address of the
        // kernel's choosing, unmapped as this drops.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes,
                libc::PROT_READ,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                char_dev.as_raw_fd(),
                0,
            )
        };
        if at == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            log::warn!("cladefsd: mapping a ublk queue's descriptors: {err}");
            return Err(errno_of(&err));
        }
        let at = std::ptr::NonNull::new(at.cast()).ok_or(Errno::EIO)?;
        Ok(Self { at, bytes })
    }

    /// The request of `tag`, below the depth mapped.
    fn get(&self, tag: u16) -> sys::IoDesc {
        // SAFETY: `tag` is below the depth mapped (the kernel's, checked by the caller), whose
        // descriptors are aligned as the kernel lays them out, and alive while this is.
        unsafe { self.at.as_ptr().add(usize::from(tag)).read_volatile() }
    }
}

impl Drop for Descriptors {
    fn drop(&mut self) {
        // SAFETY: Unmaps what `map` mapped, which nothing reads any more.
        if unsafe { libc::munmap(self.at.as_ptr().cast(), self.bytes) } != 0 {
            log::warn!(
                "cladefsd: unmapping a ublk queue's descriptors: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

impl Device {
    /// Adds and starts a read-only device of `source`'s bytes, its reads run on `runtime`: once
    /// its block device ([`block_path`]) is there. Blocks meanwhile, the kernel reading the device
    /// as it adds it: called on a blocking thread.
    pub(crate) fn start(
        source: Arc<dyn Source>,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, Errno> {
        let size = source.size() / SECTOR * SECTOR;
        if size == 0 {
            return Err(Errno::EINVAL);
        }
        let control = open_control()?;
        let info = sys::DevInfo {
            nr_hw_queues: 1,
            queue_depth: DEPTH,
            max_io_buf_bytes: MAX_IO_BYTES,
            dev_id: u32::MAX,
            flags: sys::F_CMD_IOCTL_ENCODE | sys::F_USER_COPY,
            ublksrv_flags: MAGIC,
            ..Default::default()
        };
        let info = control::add(&control, info).inspect_err(|errno| {
            log::warn!("cladefsd: adding a ublk device: {errno}");
        })?;
        let id = info.dev_id;
        let started = (|| {
            // A kernel without user copy (before 6.5) drops the flag it doesn't know.
            if info.flags & sys::F_USER_COPY == 0 {
                log::warn!("cladefsd: ublk device {id}: the kernel copies no user data (6.5+)");
                return Err((Errno::ENOTSUP, None));
            }
            let max_sectors = info.max_io_buf_bytes / SECTOR as u32;
            let params = sys::Params {
                len: size_of::<sys::Params>() as u32,
                types: sys::PARAM_TYPE_BASIC,
                basic: sys::ParamBasic {
                    attrs: sys::ATTR_READ_ONLY,
                    logical_bs_shift: 9,
                    physical_bs_shift: 12,
                    io_opt_shift: 12,
                    io_min_shift: 12,
                    max_sectors,
                    dev_sectors: size / SECTOR,
                    ..Default::default()
                },
            };
            control::set_params(&control, id, params).map_err(|errno| (errno, None))?;
            let char_dev = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC)
                .open(char_path(id))
                .map_err(|err| {
                    log::warn!("cladefsd: opening {}: {err}", char_path(id).display());
                    (errno_of(&err), None)
                })?;
            let served = Arc::new(Served::default());
            let (queue, shared) =
                Queue::spawn(id, char_dev, info, source, runtime, Arc::clone(&served))
                    .map_err(|errno| (errno, None))?;
            let device = Device { id, shared, queue: Some(queue), served };
            match control::start(&control, id) {
                Ok(()) => Ok(device),
                Err(errno) => Err((errno, Some(device))),
            }
        })();
        match started {
            Ok(device) => Ok(device),
            Err((errno, device)) => {
                log::warn!("cladefsd: starting ublk device {id}: {errno}");
                match device {
                    Some(mut device) => device.stop_on(&control, true),
                    None => {
                        if let Err(err) = control::delete(&control, id) {
                            log::warn!("cladefsd: deleting ublk device {id}: {err}");
                        }
                    }
                }
                Err(errno)
            }
        }
    }

    /// Its ID: its block device is `/dev/ublkb<ID>`.
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    /// What it served.
    pub(crate) fn served(&self) -> &Served {
        &self.served
    }

    /// Whether something has its block device open, as a filesystem mounted on it: whether it
    /// can't be opened exclusively.
    pub(crate) fn busy(&self) -> Result<bool, Errno> {
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EXCL | libc::O_CLOEXEC)
            .open(block_path(self.id))
        {
            Ok(_) => Ok(false),
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) => Ok(true),
            Err(err) => {
                log::warn!("cladefsd: opening {}: {err}", block_path(self.id).display());
                Err(errno_of(&err))
            }
        }
    }

    /// Stops it, as the module says, and deletes it: blocks until it is gone, unless something
    /// has its block device open (`busy`), whose deletion waits for it to close it on a thread of
    /// its own. Called on a blocking thread.
    pub(crate) fn stop(mut self) {
        self.stop_now();
    }

    /// Stops it, and deletes it ([`Device::stop`]), if it is not stopped already.
    fn stop_now(&mut self) {
        if self.queue.is_none() {
            return;
        }
        match open_control() {
            Ok(control) => {
                let busy = self.busy().unwrap_or(true);
                self.stop_on(&control, !busy);
            }
            // Its thread goes all the same, its ring closed: the kernel stops a device whose
            // queue's server is gone, and the daemon's next start deletes it (`sweep`).
            Err(errno) => {
                log::error!("cladefsd: stopping ublk device {}: {errno}", self.id);
                self.leave();
            }
        }
    }

    /// Stops it through `control`, and deletes it: waiting for its deletion if `wait`, else
    /// leaving that to a thread of its own.
    fn stop_on(&mut self, control: &File, wait: bool) {
        let id = self.id;
        self.shared.stopping.store(true, Ordering::Release);
        self.shared.wake();
        if let Err(errno) = control::stop(control, id) {
            log::warn!("cladefsd: stopping ublk device {id}: {errno}");
        }
        self.leave();
        let delete = move |control: &File| {
            if let Err(errno) = control::delete(control, id) {
                log::warn!("cladefsd: deleting ublk device {id}: {errno}");
            }
        };
        if wait {
            return delete(control);
        }
        match control.try_clone() {
            Ok(control) => {
                // A thread outside the simulation, as ublk is, waiting in the kernel's DEL_DEV.
                let deleting = std::thread::Builder::new()
                    .name(format!("ublk{id} delete"))
                    .spawn(move || delete(&control));
                if let Err(err) = deleting {
                    log::error!("cladefsd: deleting ublk device {id}: {err}");
                }
            }
            Err(err) => log::error!("cladefsd: deleting ublk device {id}: {err}"),
        }
    }

    /// Has its queue's thread leave, and waits for it.
    fn leave(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        self.shared.leaving.store(true, Ordering::Release);
        self.shared.wake();
        if let Some(queue) = self.queue.take()
            && queue.join().is_err()
        {
            log::error!("cladefsd: ublk device {}'s queue panicked", self.id);
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if self.queue.is_some() {
            log::error!("cladefsd: ublk device {} dropped unstopped: stopping it", self.id);
            self.stop_now();
        }
    }
}

/// What a tag of a queue does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    /// Its fetch is with the kernel, waiting for a request.
    Fetching,
    /// Its request reads, the read of this generation.
    Reading(u64),
    /// The kernel took its fetch back: no request comes for it.
    Gone,
}

/// The user data of the ring's read of its eventfd: past every tag's.
const WAKE: u64 = u64::MAX;

/// A device's queue, run by a thread of its own ([`Queue::run`]).
struct Queue {
    id: u32,
    ring: IoUring,
    char_dev: File,
    descriptors: Descriptors,
    shared: Arc<Shared>,
    source: Arc<dyn Source>,
    runtime: tokio::runtime::Handle,
    served: Arc<Served>,
    size: u64,
    max_bytes: u32,
    tags: Vec<Tag>,
    /// The reads in flight, by tag, to abort as the device stops.
    reads: Vec<Option<tokio::task::AbortHandle>>,
    generation: u64,
    /// What the ring reads the eventfd into, alive while its read is in flight.
    woken: Box<[u8; 8]>,
}

impl Queue {
    /// Its thread, once it fetched every tag's request, and what it shares; or why it couldn't.
    fn spawn(
        id: u32,
        char_dev: File,
        info: sys::DevInfo,
        source: Arc<dyn Source>,
        runtime: tokio::runtime::Handle,
        served: Arc<Served>,
    ) -> Result<(std::thread::JoinHandle<()>, Arc<Shared>), Errno> {
        // Blocking: io_uring answers a read of a non-blocking file at once, `EAGAIN`, where it
        // waits for a blocking one's.
        // SAFETY: A plain system call, whose descriptor is owned at once.
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        if wake < 0 {
            return Err(errno_of(&std::io::Error::last_os_error()));
        }
        // SAFETY: `wake` is a descriptor just made, owned by nothing else.
        let wake = unsafe { OwnedFd::from_raw_fd(wake) };
        let shared = Arc::new(Shared {
            done: Mutex::new(Vec::new()),
            wake,
            stopping: AtomicBool::new(false),
            leaving: AtomicBool::new(false),
        });
        let depth = info.queue_depth;
        let descriptors = Descriptors::map(&char_dev, depth)?;
        // Each tag's command and the eventfd's read at once, at most.
        let ring = IoUring::builder().build(u32::from(depth) + 1).map_err(|err| {
            log::warn!("cladefsd: ublk device {id}'s ring: {err}");
            errno_of(&err)
        })?;
        let size = source.size() / SECTOR * SECTOR;
        let queue = Queue {
            id,
            ring,
            char_dev,
            descriptors,
            shared: Arc::clone(&shared),
            source,
            runtime,
            served,
            size,
            max_bytes: info.max_io_buf_bytes,
            tags: vec![Tag::Fetching; usize::from(depth)],
            reads: vec![None; usize::from(depth)],
            generation: 0,
            woken: Box::new([0; 8]),
        };
        let (ready, readied) = std::sync::mpsc::sync_channel(1);
        // A thread outside the simulation, as ublk is: the kernel takes a queue's commands from
        // one thread.
        let thread = std::thread::Builder::new()
            .name(format!("ublk{id}"))
            .spawn(move || queue.run(ready))
            .map_err(|err| {
                log::warn!("cladefsd: ublk device {id}'s thread: {err}");
                errno_of(&err)
            })?;
        match readied.recv() {
            Ok(Ok(())) => Ok((thread, shared)),
            Ok(Err(errno)) => {
                drop(thread.join());
                Err(errno)
            }
            Err(_) => {
                drop(thread.join());
                Err(Errno::EIO)
            }
        }
    }

    /// Fetches every tag's request, says so on `ready` (or why not), then serves them until the
    /// device is gone ([`Shared::leaving`]) and nothing is in flight; then closes its ring, which
    /// cancels its fetches.
    fn run(mut self, ready: std::sync::mpsc::SyncSender<Result<(), Errno>>) {
        let fetched = self.fetch_all();
        // The starter waits for it.
        let _ = ready.send(fetched);
        if fetched.is_err() {
            return;
        }
        loop {
            if self.shared.leaving.load(Ordering::Acquire) && !self.in_flight() {
                // What it answered last goes before its ring closes.
                if let Err(err) = self.ring.submit() {
                    log::warn!("cladefsd: ublk device {}'s ring: {err}", self.id);
                }
                break;
            }
            match self.ring.submit_and_wait(1) {
                Ok(_) => {}
                Err(err) if err.raw_os_error() == Some(libc::EINTR) => continue,
                Err(err) => {
                    log::error!("cladefsd: ublk device {}'s ring: {err}", self.id);
                    break;
                }
            }
            let completed: Vec<(u64, i32)> =
                self.ring.completion().map(|cqe| (cqe.user_data(), cqe.result())).collect();
            for (data, result) in completed {
                match data {
                    WAKE => self.woken(result),
                    tag => self.taken(tag as u16, result),
                }
            }
        }
        log::info!("cladefsd: ublk device {}'s queue left", self.id);
    }

    /// Whether a read is in flight: none answered, the queue leaves only once there is none.
    fn in_flight(&self) -> bool {
        self.tags.iter().any(|tag| matches!(tag, Tag::Reading(_)))
    }

    /// Pushes `entry` to the ring: there is room for each tag's and the eventfd's.
    fn push(&mut self, entry: squeue::Entry) {
        // SAFETY: What the entry points at is the queue's, alive as long as it: none of a tag's
        // commands points at anything (user copy), the eventfd's read at `woken`.
        let pushed = unsafe { self.ring.submission().push(&entry) };
        if pushed.is_err() {
            // The ring holds a tag's command and the eventfd's read at most at once.
            log::error!("cladefsd: ublk device {}'s ring full", self.id);
        }
    }

    /// Reads the eventfd: what wakes the queue.
    fn read_wake(&mut self) {
        let entry =
            opcode::Read::new(types::Fd(self.shared.wake.as_raw_fd()), self.woken.as_mut_ptr(), 8)
                .build()
                .user_data(WAKE);
        self.push(entry);
    }

    /// The command `op` of `tag`, answering its request with `result`, if a commit.
    fn command(&self, op: u32, tag: u16, result: i32) -> squeue::Entry {
        let cmd = sys::IoCmd { q_id: 0, tag, result, addr: 0 };
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(cmd.as_bytes());
        opcode::UringCmd16::new(types::Fd(self.char_dev.as_raw_fd()), op)
            .cmd(bytes)
            .build()
            .user_data(u64::from(tag))
    }

    /// Fetches every tag's first request, and reads the eventfd: `Err` if the kernel refused any.
    fn fetch_all(&mut self) -> Result<(), Errno> {
        for tag in 0..self.tags.len() as u16 {
            let entry = self.command(sys::U_IO_FETCH_REQ, tag, -1);
            self.push(entry);
        }
        self.read_wake();
        self.ring.submit().map_err(|err| {
            log::warn!("cladefsd: ublk device {}'s fetches: {err}", self.id);
            errno_of(&err)
        })?;
        // A fetch refused completes as it is submitted; one taken, only with its request.
        let refused = self.ring.completion().map(|cqe| cqe.result()).find(|result| *result < 0);
        match refused {
            Some(result) => {
                log::warn!(
                    "cladefsd: ublk device {}'s fetch refused: {}",
                    self.id,
                    Errno::from_raw(-result)
                );
                Err(Errno::from_raw(-result))
            }
            None => Ok(()),
        }
    }

    /// The eventfd's read done, `result`: answers the reads done, and reads it again.
    fn woken(&mut self, result: i32) {
        if result < 0 && result != -libc::EAGAIN {
            log::warn!("cladefsd: ublk device {}'s eventfd: {}", self.id, Errno::from_raw(-result));
        }
        let done = std::mem::take(
            &mut *self.shared.done.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (tag, generation, read) in done {
            // A read aborted as the device stopped was answered then.
            if self.tags.get(usize::from(tag)) == Some(&Tag::Reading(generation)) {
                self.reads[usize::from(tag)] = None;
                self.answer_read(tag, read);
            }
        }
        if self.shared.stopping.load(Ordering::Acquire) {
            self.fail_reads();
        }
        if !self.shared.leaving.load(Ordering::Acquire) || self.in_flight() {
            self.read_wake();
        }
    }

    /// Fails every read in flight, the device stopping.
    fn fail_reads(&mut self) {
        for tag in 0..self.tags.len() as u16 {
            if let Tag::Reading(_) = self.tags[usize::from(tag)] {
                if let Some(read) = self.reads[usize::from(tag)].take() {
                    read.abort();
                }
                self.answer(tag, -libc::EIO);
            }
        }
    }

    /// Answers `tag`'s request with `result`, and fetches its next.
    fn answer(&mut self, tag: u16, result: i32) {
        if result < 0 {
            self.served.errors.fetch_add(1, Ordering::Relaxed);
        }
        self.tags[usize::from(tag)] = Tag::Fetching;
        let entry = self.command(sys::U_IO_COMMIT_AND_FETCH_REQ, tag, result);
        self.push(entry);
    }

    /// Answers `tag`'s read with what it read, `read`: its data copied into the request.
    fn answer_read(&mut self, tag: u16, read: Result<Vec<u8>, Errno>) {
        let result = read.and_then(|data| {
            self.char_dev.write_all_at(&data, sys::io_buf(0, tag)).map_err(|err| {
                log::warn!("cladefsd: ublk device {}: copying a read: {err}", self.id);
                errno_of(&err)
            })?;
            Ok(data.len())
        });
        match result {
            Ok(len) => {
                self.served.reads.fetch_add(1, Ordering::Relaxed);
                self.served.bytes.fetch_add(len as u64, Ordering::Relaxed);
                self.answer(tag, len as i32);
            }
            Err(errno) => self.answer(tag, -errno.raw()),
        }
    }

    /// `tag`'s command completed with `result`: a request taken, or its fetch taken back.
    fn taken(&mut self, tag: u16, result: i32) {
        if usize::from(tag) >= self.tags.len() {
            log::error!("cladefsd: ublk device {}: a completion of tag {tag}", self.id);
            return;
        }
        match result {
            sys::IO_RES_OK => self.request(tag),
            sys::IO_RES_ABORT => self.tags[usize::from(tag)] = Tag::Gone,
            _ => {
                log::warn!(
                    "cladefsd: ublk device {}: tag {tag}'s command failed: {}",
                    self.id,
                    Errno::from_raw(-result)
                );
                self.tags[usize::from(tag)] = Tag::Gone;
            }
        }
    }

    /// `tag`'s request, taken: a read starts on the runtime, what else is answered at once.
    fn request(&mut self, tag: u16) {
        let desc = self.descriptors.get(tag);
        let op = desc.op_flags & 0xff;
        let offset = desc.start_sector.checked_mul(SECTOR);
        let len = u64::from(desc.nr_sectors) * SECTOR;
        let within = offset
            .and_then(|offset| offset.checked_add(len))
            .is_some_and(|end| end <= self.size && len <= u64::from(self.max_bytes));
        match op {
            sys::IO_OP_READ if !within => {
                log::warn!(
                    "cladefsd: ublk device {}: a read of {len} bytes at sector {} past it",
                    self.id,
                    desc.start_sector
                );
                self.answer(tag, -libc::EINVAL);
            }
            sys::IO_OP_READ if self.shared.stopping.load(Ordering::Acquire) => {
                self.answer(tag, -libc::EIO);
            }
            sys::IO_OP_READ => {
                let offset = offset.expect("within");
                self.generation += 1;
                let generation = self.generation;
                self.tags[usize::from(tag)] = Tag::Reading(generation);
                let (source, shared) = (Arc::clone(&self.source), Arc::clone(&self.shared));
                let read = self.runtime.spawn(async move {
                    let read = source.read(offset, len as u32).await.and_then(|data| {
                        match data.len() as u64 == len {
                            true => Ok(data),
                            false => {
                                log::error!(
                                    "cladefsd: a mounted disk read {} bytes of {len}",
                                    data.len()
                                );
                                Err(Errno::EIO)
                            }
                        }
                    });
                    shared
                        .done
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((tag, generation, read));
                    shared.wake();
                });
                self.reads[usize::from(tag)] = Some(read.abort_handle());
            }
            sys::IO_OP_FLUSH => self.answer(tag, 0),
            sys::IO_OP_WRITE
            | sys::IO_OP_DISCARD
            | sys::IO_OP_WRITE_SAME
            | sys::IO_OP_WRITE_ZEROES => self.answer(tag, -libc::EROFS),
            _ => self.answer(tag, -libc::EOPNOTSUPP),
        }
    }
}

/// Deletes the devices a cladefs daemon added ([`MAGIC`]) whose process is gone, as a daemon
/// killed leaves them: what the kernel stopped, but keeps until deleted. Those of a process alive
/// (this one's, another daemon's) stay. Blocks: called on a blocking thread.
pub(crate) fn sweep() -> Result<usize, Errno> {
    let control = open_control()?;
    let entries = match std::fs::read_dir("/sys/class/ublk-char") {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            log::warn!("cladefsd: listing ublk devices: {err}");
            return Err(errno_of(&err));
        }
    };
    let mut swept = 0;
    for entry in entries {
        let entry = entry.map_err(|err| errno_of(&err))?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_prefix("ublkc")) else { continue };
        let Ok(id) = id.parse::<u32>() else { continue };
        let info = match control::info(&control, id) {
            Ok(info) => info,
            // Gone since listed.
            Err(errno) if errno == Errno::from_raw(libc::ENODEV) || errno == Errno::ENOENT => {
                continue;
            }
            Err(errno) => {
                log::warn!("cladefsd: ublk device {id}'s info: {errno}");
                continue;
            }
        };
        if info.ublksrv_flags != MAGIC || alive(info.ublksrv_pid) {
            continue;
        }
        log::warn!(
            "cladefsd: deleting ublk device {id}, left by process {} gone",
            info.ublksrv_pid
        );
        if let Err(errno) = control::stop(&control, id) {
            log::warn!("cladefsd: stopping ublk device {id}: {errno}");
        }
        match control::delete(&control, id) {
            Ok(()) => swept += 1,
            Err(errno) => log::warn!("cladefsd: deleting ublk device {id}: {errno}"),
        }
    }
    Ok(swept)
}

/// Whether the process `pid` is alive: one never started (0) is not.
fn alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: A plain system call, sending no signal.
    let sent = unsafe { libc::kill(pid, 0) };
    sent == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Whether the host serves ublk devices: whether it has [`CONTROL`].
pub(crate) fn available() -> bool {
    Path::new(CONTROL).exists()
}
