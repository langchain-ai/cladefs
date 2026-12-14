// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a read-only kernel block device served by this process through Linux's ublk (board
//! 15893): `/dev/ublkbN`, whose reads the kernel hands to a queue of requests this process takes
//! from `/dev/ublkcN` over io_uring, and answers ([`Device`]). What it reads is a [`Source`]'s, a
//! mounted disk's version: this is the host's [`mounted::Backend`] ([`Ublk`]). All of it is outside
//! the simulation, as ublk is: none of it is built under madsim.
//!
//! - **Control.** A device is added, given its parameters, started, stopped and deleted with
//!   commands to `/dev/ublk-control`, each an io_uring `URING_CMD` of its own ring ([`control`]),
//!   whose payload the command owns until the kernel answered it. A host with no ublk (no
//!   `/dev/ublk-control`) mounts nothing: `ENOTSUP`, never a slower path. Nor does a kernel that
//!   can't delete a device without waiting for its last opener (`DEL_DEV_ASYNC`, dispatched from
//!   Linux 6.11: stock 6.9 and 6.10 answer it `ENOTSUPP`), found by a probe before the first mount
//!   ([`Probed`], hotbed review 516 #3304, #3305). What the lifecycle asks of the host's ublk is a
//!   [`Kernel`]'s, so that tests script it.
//! - **One queue, one thread.** The kernel takes a queue's commands from one thread alone, the
//!   one that fetched its first request (6.9's `ubq_daemon`), so each device has a thread of its
//!   own running its queue ([`Queue`]): it takes requests, starts each read on the daemon's
//!   runtime, and answers each once its read is done, copying the data into the request with
//!   `pwrite` on `/dev/ublkcN` (`UBLK_F_USER_COPY`), so that no buffer of the queue outlives its
//!   request; what wakes it is a poll of an eventfd, which has no buffer either. A read's data is
//!   the queue's for as long as it is in flight alone: at most [`DEPTH`] reads of
//!   [`MAX_IO_BYTES`] each. A thread a mounted disk, as hosts mount few (hotbed question 684). A
//!   queue whose ring fails says so ([`mounted::Device::failed`]), its reads aborted.
//! - **Read only.** The device says it is read-only (`UBLK_ATTR_READ_ONLY`): a write, a discard
//!   that reaches it anyway fails (`EROFS`), a flush has nothing to do.
//! - **Detaching** ([`Device::detach_on`]) refuses while something claims the block device (a
//!   filesystem mounted on it: what can't open it exclusively), unless forced, and holds the claim
//!   itself from then on, so that nothing claims it between. It fails what is in flight and what
//!   comes after (`EIO`), so that nothing a read waits for (object storage out of reach) holds it:
//!   the kernel's `STOP_DEV` takes the disk away once its requests are answered; the queue's thread
//!   then leaves, its ring closed, which cancels its fetches; and the device is deleted, freed once
//!   nothing has it open, never waited for ([`delete`]). Forced, nothing is asked of its block
//!   device: its reads fail first. The daemon's drain fails every device's reads first of all,
//!   holding nothing an unmount holds ([`Ublk`]'s `stop_reads`, hotbed review 516 #3307).
//! - **Leftovers.** A device whose process is gone (a daemon killed) is stopped by the kernel, but
//!   stays until deleted: [`sweep_on`] deletes those a cladefs daemon added whose process is gone,
//!   which each says from its adding on ([`owner_flags`]), and those this daemon gave up undeleted
//!   ([`Leftovers`]), which its process alive hides from the rest. Adding and sweeping hold the
//!   host's devices for one daemon at a time ([`exclusive`]), so that no sweep deletes a device
//!   being added under an ID it found free.

use crate::mounted::{self, ReadData, Served, Source, Starting};
use cladefs_core::Errno;
use io_uring::{IoUring, cqueue, opcode, squeue, types};
// ublk's devices are the real host's, outside the simulation: none is built under madsim.
use std::collections::BTreeSet;
use std::fs::File;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use zerocopy::{FromBytes as _, IntoBytes};

/// Linux's ublk control device: what has a host serve ublk devices.
const CONTROL: &str = "/dev/ublk-control";

/// Requests in flight a device takes at once: its queue's depth.
const DEPTH: u16 = 64;

/// The most bytes a request reads.
const MAX_IO_BYTES: u32 = 512 << 10;

/// The bytes of a sector, which requests are counted in.
const SECTOR: u64 = mounted::SECTOR;

/// Legacy server-flags tag from pre-board-15966 cladefs daemons, which stored only the numeric PID
/// in the low 32 bits (`"CLAD"`). Recognized on sweep for upgrade compatibility.
const LEGACY_OWNER_TAG: u64 = u32::from_le_bytes(*b"CLAD") as u64;

/// Relative path of the ublk control node inside Linux's singleton `devtmpfs` superblock.
const CONTROL_DEVTMPFS_PATH: &str = "/ublk-control";

/// What the devices a cladefs daemon adds say they are, in the high 16 bits of the field of their
/// info the kernel keeps for their server (`ublksrv_flags`), untouched: `OWNER_TAG`
/// ([`owner_flags`]), paired with bit 47 (`SHARED_DEVTMPFS_BIT`) + the exact untruncated 23-bit
/// `st_ino` of `/dev/ublk-control` on Linux's global singleton `devtmpfs` superblock and a random
/// non-zero 24-bit instance token bound to a kernel-lifetime-bound `F_OFD_SETLK` write lock on
/// `/dev/ublk-control`. Requiring exact `devtmpfs` superblock + exact `st_ino` equality (with no
/// hash truncation) guarantees zero collisions across separately instantiated control device nodes
/// (board 15966, review 558 #3591, review 559 #3596, review 560 #3600).
const OWNER_TAG: u64 = 0xC1D3;
const OWNER_TAG_SHIFT: u32 = 48;
const SHARED_DEVTMPFS_BIT: u64 = 1u64 << 47;
const INODE_BITS: u32 = 23;
const INODE_MASK: u32 = (1 << INODE_BITS) - 1;
const TOKEN_BITS: u32 = 24;
const TOKEN_MASK: u32 = (1 << TOKEN_BITS) - 1;

/// Per-daemon ublk owner identity stamped into `ublksrv_flags` alongside [`OWNER_TAG`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnerId {
    /// Exact untruncated `st_ino` (`1..=INODE_MASK`) on Linux's global singleton `devtmpfs`
    /// superblock at `/ublk-control`, when verified via `/proc/self/fdinfo` and
    /// `/proc/self/mountinfo`; `None` if `/dev/ublk-control` is an unshared device-node alias or
    /// its `devtmpfs` identity cannot be established (review 560 #3600).
    shared_ino: Option<u32>,
    /// Non-zero 24-bit byte offset of the `F_OFD_SETLK` write lock on the control inode.
    token: u32,
}

/// Identity stamped into a ublk device's `ublksrv_flags` by a cladefs daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    /// Per-instance token tied to an `F_OFD_SETLK` write lock on `/dev/ublk-control` held for the
    /// daemon's lifetime.
    Token(OwnerId),
    /// Legacy numeric PID tag from pre-board-15966 daemons.
    LegacyPid(u32),
}

/// The server's flags of a device added by a daemon holding `owner`: [`OWNER_TAG`], whether it
/// verified the shared `devtmpfs` control inode (plus its exact `st_ino`), and its OFD lock token,
/// said from its adding on so [`sweep_on_with`] never mistakes a device being added for an orphan
/// (hotbed review 500 #3134, board 15966, review 560 #3600).
fn owner_flags(owner: OwnerId) -> u64 {
    debug_assert!(owner.token != 0 && owner.token <= TOKEN_MASK);
    let ino_bits = match owner.shared_ino {
        Some(ino) if ino != 0 && ino <= INODE_MASK => {
            SHARED_DEVTMPFS_BIT | (u64::from(ino) << TOKEN_BITS)
        }
        _ => 0,
    };
    (OWNER_TAG << OWNER_TAG_SHIFT) | ino_bits | u64::from(owner.token & TOKEN_MASK)
}

/// Legacy PID-only flags (`"CLAD"`), kept for backward-compatible sweep tests.
#[cfg(test)]
fn legacy_owner_flags(pid: u32) -> u64 {
    (LEGACY_OWNER_TAG << 32) | u64::from(pid)
}

/// The daemon identity stamped into `flags`, if a cladefs daemon added the device.
fn owner_of(flags: u64) -> Option<Owner> {
    if (flags >> OWNER_TAG_SHIFT) == OWNER_TAG {
        let shared = (flags & SHARED_DEVTMPFS_BIT) != 0;
        let raw_ino = ((flags >> TOKEN_BITS) as u32) & INODE_MASK;
        let shared_ino = (shared && raw_ino != 0).then_some(raw_ino);
        let token = (flags as u32) & TOKEN_MASK;
        return Some(Owner::Token(OwnerId { shared_ino, token }));
    }
    if (flags >> 32) == LEGACY_OWNER_TAG {
        let id = u32::try_from(flags & u64::from(u32::MAX)).expect("the low half of a u64");
        return Some(Owner::LegacyPid(id));
    }
    None
}

/// Verifies from `/proc/self/fdinfo/<fd>`, `/proc/self/mountinfo`, and `readlink(/proc/self/fd/<fd>)`
/// that an open descriptor resolves to `expected_rel_path` (e.g. `"/ublk-control"`) on Linux's
/// single global `devtmpfs` superblock (`drivers/base/devtmpfs.c`, review 560 #3600).
fn parse_devtmpfs_control_path(
    fdinfo: &str,
    mountinfo: &str,
    fd_link: &str,
    expected_rel_path: &str,
) -> bool {
    if !fd_link.starts_with('/') || fd_link.ends_with(" (deleted)") {
        return false;
    }
    let Some(mnt_id) = fdinfo.lines().find_map(|line| {
        // Invalid input yields no usable record.
        line.strip_prefix("mnt_id:").and_then(|rest| rest.trim().parse::<u64>().ok())
    }) else {
        return false;
    };
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 8 {
            continue;
        }
        // Invalid input yields no usable record.
        if fields[0].parse::<u64>().ok() != Some(mnt_id) {
            continue;
        }
        let Some(dash_rel) = fields[6..].iter().position(|&f| f == "-") else {
            return false;
        };
        let fstype = fields.get(6 + dash_rel + 1).copied();
        if fstype != Some("devtmpfs") {
            return false;
        }
        let root = fields[3];
        let mount_point = fields[4];
        return if fd_link == mount_point {
            root == expected_rel_path
        } else if mount_point == "/" {
            if root == "/" {
                fd_link == expected_rel_path
            } else {
                format!("{root}{fd_link}") == expected_rel_path
            }
        } else if let Some(suffix) = fd_link.strip_prefix(mount_point)
            && suffix.starts_with('/')
        {
            if root == "/" {
                suffix == expected_rel_path
            } else {
                format!("{root}{suffix}") == expected_rel_path
            }
        } else {
            false
        };
    }
    false
}

/// Returns the exact untruncated `st_ino` (`1..=INODE_MASK`) of `file` iff `file` is a live
/// character device at `expected_rel_path` on Linux's global singleton `devtmpfs` superblock.
/// Propagates transient `/proc/self` or `fstat` I/O errors (such as `EMFILE`) so callers retry
/// instead of caching an unverified owner identity, and returns `Err(EXDEV)` for private `tmpfs`
/// device-node aliases, unlinked nodes, or out-of-range inode numbers (review 560 #3600, boards
/// 16044, 16045).
fn shared_devtmpfs_inode(file: &File, expected_rel_path: &str) -> Result<u32, Errno> {
    let meta = file.metadata().map_err(|err| errno_of(&err))?;
    if !meta.file_type().is_char_device() {
        return Err(Errno::EXDEV);
    }
    let Ok(ino) = u32::try_from(meta.ino()) else {
        return Err(Errno::EXDEV);
    };
    if ino == 0 || ino > INODE_MASK {
        return Err(Errno::EXDEV);
    }
    let fd = file.as_raw_fd();
    // The real host's `/proc/self` pseudo-filesystem, outside the simulation.
    let fdinfo =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).map_err(|err| errno_of(&err))?;
    // The real host's `/proc/self/mountinfo` pseudo-filesystem, outside the simulation.
    let mountinfo =
        std::fs::read_to_string("/proc/self/mountinfo").map_err(|err| errno_of(&err))?;
    // The real host's `/proc/self/fd` pseudo-filesystem, outside the simulation.
    let fd_link =
        std::fs::read_link(format!("/proc/self/fd/{fd}")).map_err(|err| errno_of(&err))?;
    let Some(fd_link) = fd_link.to_str() else {
        return Err(Errno::EXDEV);
    };
    if !parse_devtmpfs_control_path(&fdinfo, &mountinfo, fd_link, expected_rel_path) {
        return Err(Errno::EXDEV);
    }
    Ok(ino)
}

/// The gone daemon identity that added a device whose kernel info is `info`, if it is orphaned:
/// - Other servers' devices, this daemon's own verified devices (`own` / `own_pid`), and devices
///   whose owner is still alive according to `is_alive` are not orphans.
/// - Transient or unverified-inode liveness probe errors (`EMFILE`, `EXDEV`) propagate as `Err` so
///   the sweep neither deletes a live device nor falsely marks the host swept (board 15966, review
///   560 #3600, boards 16044, 16045).
/// - If a cladefs-tagged device's owner is already gone while the kernel still reports
///   `UBLK_S_DEV_LIVE` (delayed `ublk_nosrv_work` exit transition), preserve the device and return
///   `Err(EAGAIN)` so `mounted::sweep` clears its cached success and retries on the next mount
///   (review 559 #3597, review 560 #3601).
fn orphaned(
    info: &sys::DevInfo,
    own: Option<OwnerId>,
    own_pid: u32,
    is_alive: impl Fn(Owner) -> Result<bool, Errno>,
) -> Result<Option<Owner>, Errno> {
    let Some(owner) = owner_of(info.ublksrv_flags) else {
        return Ok(None);
    };
    match owner {
        Owner::Token(id) if id.shared_ino.is_some() && id.token != 0 && Some(id) == own => {
            return Ok(None);
        }
        Owner::LegacyPid(pid) if pid != 0 && pid == own_pid => return Ok(None),
        _ => {}
    }
    if is_alive(owner)? {
        return Ok(None);
    }
    if info.state == sys::DEV_STATE_LIVE {
        return Err(Errno::EAGAIN);
    }
    Ok(Some(owner))
}

/// Builds an Open File Description (`F_OFD_*`) byte-range lock descriptor at byte `token`
/// (`l_len = 1`, `l_pid = 0` as required by Linux for OFD locks).
fn ofd_flock(token: u32, l_type: libc::c_short) -> libc::flock {
    // SAFETY: `libc::flock` is a plain C struct; zero-initialization is valid.
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = l_type;
    fl.l_whence = libc::SEEK_SET as libc::c_short;
    fl.l_start = libc::off_t::from(token);
    fl.l_len = 1;
    fl.l_pid = 0;
    fl
}

/// Kernel-lifetime-bound liveness proof for a daemon's ublk devices (board 15966, review 558
/// #3591, review 560 #3600): holds an Open File Description (`F_OFD_SETLK`) write lock at byte
/// offset `id.token` (`1..=TOKEN_MASK`) directly on `/dev/ublk-control`'s kernel inode and records
/// its exact `st_ino` on Linux's singleton `devtmpfs` superblock when verified. Because OFD locks
/// live on that single kernel inode (independent of network, PID, or mount namespaces and
/// independent of BSD `flock(2)`), every daemon sharing `devtmpfs:/ublk-control` observes the exact
/// same lock context, while separate device-node aliases are rejected with `EXDEV` without any hash
/// collision risk, and the kernel automatically releases the lock on exit or `SIGKILL`.
struct OwnerClaim {
    id: OwnerId,
    _file: File,
}

impl OwnerClaim {
    fn acquire() -> Result<Self, Errno> {
        Self::acquire_on(Path::new(CONTROL), CONTROL_DEVTMPFS_PATH)
    }

    fn acquire_on(path: &Path, expected_devtmpfs_path: &str) -> Result<Self, Errno> {
        // The real host's control device (or a test file), outside the simulation.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::NotFound => Errno::ENOTSUP,
                _ => {
                    log::warn!("cladefsd: opening {} for ublk owner claim: {err}", path.display());
                    errno_of(&err)
                }
            })?;
        // Require a verified singleton `devtmpfs` inode before claiming an owner token so
        // transient `/proc` failures (e.g. `EMFILE`) leave the owner unclaimed for retry and
        // private control-node aliases cannot allocate unverified tokens (boards 16044, 16045).
        let shared_ino =
            shared_devtmpfs_inode(&file, expected_devtmpfs_path).inspect_err(|err| {
                log::warn!(
                    "cladefsd: verifying shared devtmpfs identity of {}: {err}",
                    path.display()
                );
            })?;
        Self::acquire_with_inode(file, path, Some(shared_ino))
    }

    fn acquire_with_inode(file: File, path: &Path, shared_ino: Option<u32>) -> Result<Self, Errno> {
        for _ in 0..64 {
            // Real kernel OFD lock tokens are allocated outside the simulation.
            let token = (rand::random::<u32>() & TOKEN_MASK).max(1);
            let fl = ofd_flock(token, libc::F_WRLCK as libc::c_short);
            // SAFETY: `file` is an open fd we own and `fl` is a valid `libc::flock` with
            // `l_pid == 0` for `F_OFD_SETLK`.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &fl) } == 0 {
                return Ok(Self { id: OwnerId { shared_ino, token }, _file: file });
            }
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)) {
                continue;
            }
            log::warn!("cladefsd: acquiring ublk OFD owner lock on {}: {err}", path.display());
            return Err(errno_of(&err));
        }
        Err(Errno::EAGAIN)
    }
}

/// Probes whether the daemon owning `owner` still holds its `F_OFD_SETLK` write lock on `file`
/// (in production, `/dev/ublk-control`). Propagates any transient verification error (e.g. `EMFILE`)
/// from `control_shared_ino`, and refuses with `EXDEV` unless both the owner and sweeper verified
/// the exact same `st_ino` on Linux's global singleton `devtmpfs` superblock (review 560 #3600,
/// boards 16044, 16045).
fn token_alive_on(
    file: &File,
    control_shared_ino: Result<u32, Errno>,
    owner: OwnerId,
) -> Result<bool, Errno> {
    let ctrl_ino = control_shared_ino?;
    let Some(owner_ino) = owner.shared_ino else {
        return Err(Errno::EXDEV);
    };
    if ctrl_ino == 0 || ctrl_ino != owner_ino {
        return Err(Errno::EXDEV);
    }
    if owner.token == 0 || owner.token > TOKEN_MASK {
        return Ok(false);
    }
    let mut fl = ofd_flock(owner.token, libc::F_WRLCK as libc::c_short);
    // SAFETY: `file` is an open fd and `fl` is a valid `libc::flock` with `l_pid == 0` for
    // `F_OFD_GETLK`.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_GETLK, &mut fl) } != 0 {
        return Err(errno_of(&std::io::Error::last_os_error()));
    }
    Ok(fl.l_type != libc::F_UNLCK as libc::c_short)
}

/// Liveness check for any cladefs ublk [`Owner`] against the open `/dev/ublk-control` inode.
fn owner_alive_on(
    file: &File,
    control_shared_ino: Result<u32, Errno>,
    owner: Owner,
) -> Result<bool, Errno> {
    match owner {
        Owner::Token(id) => token_alive_on(file, control_shared_ino, id),
        Owner::LegacyPid(pid) => Ok(alive(pid)),
    }
}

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
    pub const U_CMD_START_DEV: u32 = ioc(READ | WRITE, 0x06, CTRL);
    pub const U_CMD_STOP_DEV: u32 = ioc(READ | WRITE, 0x07, CTRL);
    pub const U_CMD_SET_PARAMS: u32 = ioc(READ | WRITE, 0x08, CTRL);
    /// A device's info, asked with the path of its character device in its payload's head, as an
    /// unprivileged device (`UBLK_F_UNPRIVILEGED_DEV`) has it asked, even by root (6.5).
    pub const U_CMD_GET_DEV_INFO2: u32 = ioc(READ, 0x12, CTRL);
    /// Deletes a device without waiting for its last reference to go (6.9; dispatched only from
    /// 6.11, hotbed review 507 #3202: [`super::probe`]).
    pub const U_CMD_DEL_DEV_ASYNC: u32 = ioc(READ, 0x14, CTRL);
    pub const U_IO_FETCH_REQ: u32 = ioc(READ | WRITE, 0x20, IO);
    pub const U_IO_COMMIT_AND_FETCH_REQ: u32 = ioc(READ | WRITE, 0x21, IO);

    /// A request taken, in a fetch's completion.
    pub const IO_RES_OK: i32 = 0;
    /// The queue is going: no request will come for the tag.
    pub const IO_RES_ABORT: i32 = -libc::ENODEV;

    /// The kernel's own "operation not supported" (`include/linux/errno.h`), which a command it
    /// doesn't know answers with, as it is.
    pub const ENOTSUPP: i32 = 524;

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

    /// `UBLK_S_DEV_DEAD` (0): device added but not yet started, or server exited/stopped.
    #[cfg(test)]
    pub const DEV_STATE_DEAD: u16 = 0;
    /// `UBLK_S_DEV_LIVE` (1): device started and actively served by a live server process.
    pub const DEV_STATE_LIVE: u16 = 1;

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

/// Minimum Linux kernel `(major, minor)` that dispatches `UBLK_U_CMD_DEL_DEV_ASYNC`
/// (stock 6.9 and 6.10 answer `ENOTSUPP`, and their synchronous `DEL_DEV` waits on IDR freedom,
/// which a co-resident ublk service reusing the ID can keep false indefinitely; board 15973).
const MIN_ASYNC_DELETE_KERNEL: (u32, u32) = (6, 11);

/// Parses the leading `major.minor` pair from a Linux `utsname.release` string (e.g.
/// `"6.11.0-generic"` or `"6.9-rc1"` -> `Some((6, 11))` / `Some((6, 9))`).
fn parse_kernel_release(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    // Invalid input yields no usable record.
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor_part = parts.next()?;
    let minor_digits = minor_part.split(|c: char| !c.is_ascii_digit()).next()?;
    if minor_digits.is_empty() {
        return None;
    }
    // Invalid input yields no usable record.
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

/// The running host Linux kernel `(major, minor)` from `uname(2)`, if parseable.
fn host_kernel_release() -> Option<(u32, u32)> {
    // SAFETY: `libc::utsname` is a plain C struct of byte arrays; zero-initializing it is valid
    // and `libc::uname` populates NUL-terminated strings on success.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `uts` is a valid mutable pointer to `libc::utsname`.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return None;
    }
    // SAFETY: `libc::uname` NUL-terminates `uts.release` when it returns 0.
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
    // Invalid input yields no usable record.
    parse_kernel_release(release.to_str().ok()?)
}

/// The queues of the devices this backend started, and whether drain has already stopped reads.
#[derive(Default)]
struct Serving {
    queues: Vec<std::sync::Weak<Shared>>,
    /// Set by [`Ublk::stop_reads`] during drain so any queue that finishes starting after the
    /// pass stops its reads immediately on registration (board 15972).
    stopped: bool,
}

/// The host's [`mounted::Backend`]: Linux's ublk; whether its kernel deletes devices unwaited; the
/// devices this daemon gave up undeleted; and the queues of those it serves, whose reads the drain
/// fails holding nothing else.
#[derive(Default)]
pub(crate) struct Ublk {
    probed: Probed,
    leftovers: Arc<Leftovers>,
    /// Kernel-lifetime-bound owner claim (`F_OFD_SETLK` on `/dev/ublk-control`), acquired lazily
    /// before adding any device so PID reuse can never hide an orphaned device (board 15966).
    owner: Mutex<Option<OwnerClaim>>,
    /// The queues of the devices it started, while any holds them, plus the drain stop latch.
    #[cfg(all(test, feature = "shuttle"))]
    serving: shuttle::sync::Mutex<Serving>,
    #[cfg(not(all(test, feature = "shuttle")))]
    serving: Mutex<Serving>,
}

impl Ublk {
    /// Returns this daemon's instance owner identity, lazily acquiring its OFD write-lock claim on
    /// `/dev/ublk-control` before adding any ublk device (board 15966).
    fn ensure_owner(&self) -> Result<OwnerId, Errno> {
        let mut guard = self.owner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(claim) = guard.as_ref() {
            return Ok(claim.id);
        }
        let claim = OwnerClaim::acquire()?;
        let id = claim.id;
        *guard = Some(claim);
        Ok(id)
    }

    /// Returns this daemon's owner identity if one has already been claimed.
    fn owner_if_claimed(&self) -> Option<OwnerId> {
        self.owner.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(|c| c.id)
    }

    /// Registers `shared` with this backend, immediately stopping its reads if drain has already
    /// invoked [`Self::stop_reads`] (board 15972, board 16011).
    fn register(&self, shared: &Arc<Shared>) {
        let mut serving = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        serving.queues.retain(|kept| kept.strong_count() > 0);
        serving.queues.push(Arc::downgrade(shared));
        if serving.stopped {
            shared.stop_reads();
        }
    }

    /// Reclaims orphaned devices through `kernel` without allocating a probe device first, so a
    /// full ublk host (`ublks_max` occupied by dead daemons) can free slots before probing
    /// (board 15971). If sweeping an existing orphan proves `DEL_DEV_ASYNC` is unsupported, caches
    /// `ENOTSUP` in [`Self::probed`] so subsequent starts do not allocate another probe device
    /// (review 547 #3539).
    fn sweep_on_kernel<K: Kernel>(
        &self,
        kernel: &K,
        own: Option<OwnerId>,
        own_pid: u32,
        is_alive: impl Fn(Owner) -> Result<bool, Errno>,
    ) -> Result<usize, Errno> {
        self.probed.reject_unsupported_release(kernel)?;
        if let Some(Err(errno)) = self.probed.known() {
            return Err(errno);
        }
        let (res, async_unsupported) = sweep_on_with(kernel, own, own_pid, is_alive);
        // Record after `sweep_on_with` drops the control-device flock so `Probed`'s mutex is
        // never acquired under `exclusive` (opposite lock order to `Probed::check`; review 551
        // #3552).
        if async_unsupported {
            self.probed.record_unsupported();
        }
        res
    }
}

impl mounted::Backend for Ublk {
    fn available(&self) -> bool {
        // The real host's control device, outside the simulation.
        Path::new(CONTROL).exists()
    }

    fn sweep(&self) -> Result<usize, Errno> {
        control::reap_abandoned();
        let own = self.owner_if_claimed();
        let control = Control::open(&self.leftovers, own)?;
        self.sweep_on_kernel(&control, own, std::process::id(), |owner| {
            owner_alive_on(&control.file, control.shared_ino, owner)
        })
    }

    fn left(&self) -> bool {
        control::reap_abandoned();
        !self.leftovers.is_empty()
    }

    fn start(
        &self,
        source: Arc<dyn Source>,
        starting: &Starting,
    ) -> Result<Box<dyn mounted::Device>, Errno> {
        let owner = self.ensure_owner()?;
        let control = Control::open(&self.leftovers, Some(owner))?;
        self.probed.check(&control)?;
        let device = Device::start_on(&control, source, starting)?;
        self.register(&device.shared);
        Ok(Box::new(device))
    }

    fn stop_reads(&self) {
        let mut serving = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        serving.stopped = true;
        for shared in serving.queues.iter().filter_map(std::sync::Weak::upgrade) {
            shared.stop_reads();
        }
    }
}

/// Whether the host's kernel deletes a device without waiting for its last opener
/// (`DEL_DEV_ASYNC`), as every detach does ([`delete`]), probed once ([`probe`]): `ENOTSUP` for
/// every mount if not, before any is published. A probe failing otherwise is tried again.
#[derive(Default)]
struct Probed(Mutex<Option<Result<(), Errno>>>);

impl Probed {
    /// Returns the cached probe outcome, if already determined.
    fn known(&self) -> Option<Result<(), Errno>> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that `DEL_DEV_ASYNC` is unsupported (e.g. observed while sweeping an existing
    /// orphan after restart; review 547 #3539).
    fn record_unsupported(&self) {
        let mut probed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        probed.get_or_insert(Err(Errno::ENOTSUP));
    }

    /// Rejects kernels whose `uname` release is unknown or predates Linux 6.11 (`DEL_DEV_ASYNC`)
    /// without allocating a probe device or calling waiting `DEL_DEV` (board 15973, review 547
    /// #3539).
    fn reject_unsupported_release<K: Kernel>(&self, kernel: &K) -> Result<(), Errno> {
        let mut probed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = *probed {
            return found;
        }
        Self::check_release_locked(kernel, &mut probed)
    }

    fn check_release_locked<K: Kernel>(
        kernel: &K,
        probed: &mut Option<Result<(), Errno>>,
    ) -> Result<(), Errno> {
        match kernel.release() {
            Some(version) if version >= MIN_ASYNC_DELETE_KERNEL => Ok(()),
            Some((major, minor)) => {
                log::error!(
                    "cladefsd: Linux {major}.{minor} predates {}.{} (DEL_DEV_ASYNC): mounting no \
                     disks",
                    MIN_ASYNC_DELETE_KERNEL.0,
                    MIN_ASYNC_DELETE_KERNEL.1,
                );
                *probed = Some(Err(Errno::ENOTSUP));
                Err(Errno::ENOTSUP)
            }
            None => {
                log::error!(
                    "cladefsd: cannot determine Linux kernel release ({}.{}+ required for \
                     DEL_DEV_ASYNC): mounting no disks",
                    MIN_ASYNC_DELETE_KERNEL.0,
                    MIN_ASYNC_DELETE_KERNEL.1,
                );
                *probed = Some(Err(Errno::ENOTSUP));
                Err(Errno::ENOTSUP)
            }
        }
    }

    /// What the probe through `kernel` found: probed now if it wasn't, or failed otherwise than
    /// with an answer.
    fn check<K: Kernel>(&self, kernel: &K) -> Result<(), Errno> {
        let mut probed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = *probed {
            return found;
        }
        Self::check_release_locked(kernel, &mut probed)?;
        let found = probe(kernel);
        if matches!(found, Ok(()) | Err(Errno::ENOTSUP)) {
            *probed = Some(found);
        }
        found
    }
}

/// Probes through `kernel` whether its kernel deletes a device without waiting for its last
/// opener: adds a device, never started, and deletes it with `DEL_DEV_ASYNC`. Never issues a
/// waiting `DEL_DEV` (which in Linux 6.9 releases `ublk_ctl_mutex` and waits on IDR freedom,
/// stalling indefinitely if a co-resident ublk service reuses the ID; board 15973): pre-6.11 or
/// unknown releases are rejected up front via [`Kernel::release`], and any unexpected
/// `DEL_DEV_ASYNC` refusal returns `ENOTSUP` without waiting (or recording an un-deletable
/// leftover; review 547 #3539).
fn probe<K: Kernel>(kernel: &K) -> Result<(), Errno> {
    let info = sys::DevInfo {
        nr_hw_queues: 1,
        queue_depth: 1,
        max_io_buf_bytes: MAX_IO_BYTES,
        dev_id: u32::MAX,
        flags: sys::F_CMD_IOCTL_ENCODE,
        ublksrv_flags: owner_flags(kernel.owner()),
        ..Default::default()
    };
    let id = {
        let _exclusive = kernel.exclusive()?;
        let info = kernel.add(info).inspect_err(|errno| {
            log::warn!("cladefsd: adding a ublk device to probe the kernel: {errno}");
        })?;
        // The kernel only allocates a free ID: any earlier leftover under it is already gone
        // (board 16008).
        kernel.leftovers().remove(info.dev_id);
        info.dev_id
    };
    match kernel.delete_async(id) {
        Ok(()) => Ok(()),
        Err(errno) if unsupported(errno) => {
            log::error!(
                "cladefsd: the kernel deletes no ublk device without waiting for its last opener \
                 ({errno}; Linux 6.11+ does): mounting no disks"
            );
            Err(Errno::ENOTSUP)
        }
        Err(errno) => {
            if !gone(errno) {
                log::warn!("cladefsd: deleting ublk device {id}, never started: {errno}");
                kernel.leftovers().insert(id);
            }
            Err(errno)
        }
    }
}

/// The devices this daemon added and gave up undeleted, their deleting failed (a start whose
/// undoing failed, a device dropped attached, a deletion's wait failed): its sweeps delete them
/// ([`sweep_on`]), as its own process alive has the scan for daemons gone pass them by (hotbed
/// review 507 #3207).
#[derive(Default)]
struct Leftovers(Mutex<BTreeSet<u32>>);

impl Leftovers {
    fn ids(&self) -> BTreeSet<u32> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn insert(&self, id: u32) {
        log::warn!("cladefsd: ublk device {id} left undeleted: the next sweep deletes it");
        self.0.lock().unwrap_or_else(PoisonError::into_inner).insert(id);
    }

    fn remove(&self, id: u32) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
    }

    fn is_empty(&self) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
    }
}

/// What a device's lifecycle asks of the host's ublk: its control commands, its devices' nodes,
/// and where what it gives up undeleted is kept. The host's is [`Control`]; a test's scripts it.
/// Each blocks: called on a blocking thread.
trait Kernel {
    /// The devices given up undeleted ([`Leftovers`]).
    fn leftovers(&self) -> &Arc<Leftovers>;
    /// This daemon's instance owner identity stamped into `ublksrv_flags` when adding devices
    /// (board 15966).
    fn owner(&self) -> OwnerId;
    /// The host's devices held for this daemon alone until what it returns drops ([`exclusive`]).
    fn exclusive(&self) -> Result<impl Sized + '_, Errno>;
    /// Adds a device, whose info `info` says, and returns its info as the kernel made it.
    fn add(&self, info: sys::DevInfo) -> Result<sys::DevInfo, Errno>;
    /// The info of the device `id`, asked without its character device's path (`GET_DEV_INFO`).
    fn info(&self, id: u32) -> Result<sys::DevInfo, Errno>;
    /// The info of the device `id`, asked with its character device's path (`GET_DEV_INFO2`).
    fn info2(&self, id: u32) -> Result<sys::DevInfo, Errno>;
    /// Gives the device `id` its parameters.
    fn set_params(&self, id: u32, params: sys::Params) -> Result<(), Errno>;
    /// The character device of the device `id`, open: its server's.
    fn open_char(&self, id: u32) -> Result<File, Errno>;
    /// Starts the device `id`, served by this process: once its queue fetched its requests, the
    /// kernel adds its disk, reading it as it does (its partitions), which the queue answers.
    fn start(&self, id: u32) -> Result<(), Errno>;
    /// Stops the device `id`: its disk goes, once the requests it has are answered.
    fn stop(&self, id: u32) -> Result<(), Errno>;
    /// Deletes the device `id`, which the kernel frees once nothing has its character device, or
    /// its disk, open: not waited for (`DEL_DEV_ASYNC`, hotbed review 500 #3135).
    fn delete_async(&self, id: u32) -> Result<(), Errno>;
    /// The host Linux kernel `(major, minor)` release, if known (used to reject pre-6.11 kernels
    /// before probing; board 15973).
    fn release(&self) -> Option<(u32, u32)>;
    /// The block device of the device `id`, claimed, as a filesystem mounted on it claims it,
    /// until dropped: `None` if something claims it already.
    fn claim(&self, id: u32) -> Result<Option<File>, Errno>;
    /// The host's devices' IDs.
    fn devices(&self) -> Result<Vec<u32>, Errno>;
}

/// Deletes the device `id` through `kernel`, waiting for nothing that has it open, nor for the
/// kernel to take the deletion: `DEL_DEV_ASYNC`, which a kernel that doesn't take it (before 6.11,
/// whose dispatch compares its whole encoding with its number, hotbed review 507 #3202) refuses
/// mounts for ([`probe`]); its own `ENOTSUPP` said `ENOTSUP`.
fn delete<K: Kernel>(kernel: &K, id: u32) -> Result<(), Errno> {
    kernel.delete_async(id).map_err(|errno| match unsupported(errno) {
        true => Errno::ENOTSUP,
        false => errno,
    })
}

/// Whether a control command failed with `errno` as one the kernel doesn't take: its own
/// `ENOTSUPP` (524), `EOPNOTSUPP`, or `EINVAL`.
fn unsupported(errno: Errno) -> bool {
    [Errno::from_raw(sys::ENOTSUPP), Errno::ENOTSUP, Errno::EINVAL].contains(&errno)
}

/// The info of the device `id` through `kernel`: asked with its character device's path, as an
/// unprivileged device's must be, even by root (hotbed review 507 #3214); without, where the kernel
/// doesn't take that ([`unsupported`], before 6.5) or the path isn't there.
fn inspect<K: Kernel>(kernel: &K, id: u32) -> Result<sys::DevInfo, Errno> {
    match kernel.info2(id) {
        Err(errno) if unsupported(errno) || errno == Errno::ENOENT => kernel.info(id),
        info => info,
    }
}

/// Whether a device asked about was gone, by `errno`: deleted since it was listed.
fn gone(errno: Errno) -> bool {
    errno == Errno::ENODEV || errno == Errno::ENOENT
}

/// A device served ([`Device::start_on`]), until detached ([`Device::detach_on`]).
struct Device {
    id: u32,
    /// Its queue's thread's, and what wakes it.
    shared: Arc<Shared>,
    queue: Option<std::thread::JoinHandle<()>>,
    served: Arc<Served>,
    /// Stopped: its disk gone, its queue's thread left.
    stopped: bool,
    /// Deleted: nothing of it left to do.
    deleted: bool,
    /// Given up undeleted, to the sweeps ([`Device::abandon`]): nothing of it left to do here.
    abandoned: bool,
    /// Where it is given up to.
    leftovers: Arc<Leftovers>,
}

/// A read done, of a tag's request of a generation, and what it read: answered by the queue.
type Done = (u16, u64, Result<ReadData, Errno>);

/// What a queue's thread shares with the device and its reads.
struct Shared {
    /// Reads done, which the queue answers.
    done: Mutex<Vec<Done>>,
    /// Wakes the queue's thread: a non-blocking eventfd its ring polls.
    wake: OwnedFd,
    /// Stopping: what is in flight, and what comes, fails.
    stopping: AtomicBool,
    /// Gone: its thread leaves once nothing is in flight.
    leaving: AtomicBool,
    /// Why its queue failed, its ring's error, if it did: 0 if not.
    failed: AtomicI32,
}

impl Shared {
    /// What a queue shares, its eventfd made.
    fn new() -> Result<Arc<Self>, Errno> {
        // Non-blocking: the ring polls it, and the queue reads it once woken, never waiting.
        // SAFETY: A plain system call, whose descriptor is owned at once.
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err(errno_of(&std::io::Error::last_os_error()));
        }
        // SAFETY: `wake` is a descriptor just made, owned by nothing else.
        let wake = unsafe { OwnedFd::from_raw_fd(wake) };
        Ok(Arc::new(Shared {
            done: Mutex::new(Vec::new()),
            wake,
            stopping: AtomicBool::new(false),
            leaving: AtomicBool::new(false),
            failed: AtomicI32::new(0),
        }))
    }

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

    /// Publishes a completed read to the queue unless reads are already stopping, in which case
    /// `read` (and any in-flight memory reservation it holds) is dropped immediately rather than
    /// lingering in `done` after the queue stops or exits (board 16010).
    fn finish_read(&self, tag: u16, generation: u64, read: Result<ReadData, Errno>) {
        let pushed = {
            let mut done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
            if self.stopping.load(Ordering::Acquire) {
                false
            } else {
                done.push((tag, generation, read));
                true
            }
        };
        if pushed {
            self.wake();
        }
    }

    /// Fails what is in flight, and what comes: the device stopping. Any buffered `ReadData` (and
    /// its in-flight memory reservation) is drained and dropped immediately outside the lock
    /// (board 16010).
    fn stop_reads(&self) {
        self.stopping.store(true, Ordering::Release);
        let dropped =
            std::mem::take(&mut *self.done.lock().unwrap_or_else(PoisonError::into_inner));
        drop(dropped);
        self.wake();
    }

    /// Takes what woke the queue: the eventfd's count, reset.
    fn woken(&self) {
        let mut count = [0u8; 8];
        // SAFETY: Reads at most 8 bytes into `count`, alive, from an eventfd this owns, which
        // never blocks.
        let read = unsafe { libc::read(self.wake.as_raw_fd(), count.as_mut_ptr().cast(), 8) };
        if read < 0 {
            let err = std::io::Error::last_os_error();
            // Taken already, by the read before: nothing woke it since.
            if err.raw_os_error() != Some(libc::EAGAIN) {
                log::warn!("cladefsd: a ublk queue's eventfd: {err}");
            }
        }
    }
}

/// The path of the block device of the ublk device `id`.
fn block_path(id: u32) -> PathBuf {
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

/// The host's ublk devices held for this daemon alone, as it adds one or sweeps those left, until
/// dropped: an exclusive `flock` of the control device, `control`, which every daemon opens. So no
/// daemon's sweep deletes a device another adds meanwhile under an ID it found free, nor do two
/// sweeps delete one ID twice, the second another daemon's new device of the ID (hotbed review 500
/// #3134).
struct Exclusive<'a>(&'a File);

/// Holds the host's ublk devices for this daemon alone ([`Exclusive`]) through `control`: blocks
/// until it does.
fn exclusive(control: &File) -> Result<Exclusive<'_>, Errno> {
    loop {
        // SAFETY: A plain system call on a descriptor `control` owns.
        if unsafe { libc::flock(control.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(Exclusive(control));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            log::warn!("cladefsd: holding {CONTROL}: {err}");
            return Err(errno_of(&err));
        }
    }
}

impl Drop for Exclusive<'_> {
    fn drop(&mut self) {
        // SAFETY: A plain system call on a descriptor the control file owns, alive.
        if unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0 {
            // Its closing lets it go all the same.
            log::warn!("cladefsd: letting {CONTROL} go: {}", std::io::Error::last_os_error());
        }
    }
}

/// Control commands, each a `URING_CMD` of `/dev/ublk-control` on a ring of its own, which a
/// command that waits (`START_DEV`) holds for no other device's.
mod control {
    use super::*;
    use std::sync::LazyLock;

    /// Hard bound on parked payload-bearing control rings awaiting late kernel completion after a
    /// non-retried `io_uring_enter` error (board 15970).
    pub(super) const MAX_ABANDONED: usize = 16;

    /// Minimal ring abstraction so `run_on_ring` and bounded ring reclamation can be unit-tested
    /// deterministically without `/dev/ublk-control` (board 15970).
    pub(super) trait ControlRing: Send + 'static {
        fn next_cqe(&mut self) -> Option<i32>;
        fn sq_pending(&mut self) -> usize;
        fn submit_and_wait(&mut self, want: usize) -> std::io::Result<usize>;
    }

    impl ControlRing for IoUring<squeue::Entry128, cqueue::Entry> {
        fn next_cqe(&mut self) -> Option<i32> {
            self.completion().next().map(|cqe| cqe.result())
        }

        fn sq_pending(&mut self) -> usize {
            self.submission().len()
        }

        fn submit_and_wait(&mut self, want: usize) -> std::io::Result<usize> {
            IoUring::submit_and_wait(self, want)
        }
    }

    struct AbandonedCmd {
        ring: Box<dyn ControlRing>,
        payload: Box<[u8]>,
        op: u32,
        /// Owning backend's leftovers set when `op == sys::U_CMD_ADD_DEV` so a late successful
        /// allocation reconciles its assigned `dev_id` for the next sweep (review 558 #3592).
        add_leftovers: Option<Arc<Leftovers>>,
    }

    impl AbandonedCmd {
        fn reconcile_on_complete(&self, result: i32) {
            if self.op == sys::U_CMD_ADD_DEV
                && result >= 0
                && let Some(leftovers) = self.add_leftovers.as_ref()
                && let Ok(info) = sys::DevInfo::read_from_bytes(&self.payload)
            {
                log::warn!(
                    "cladefsd: late ADD_DEV completion allocated ublk device {}: recording in \
                     leftovers for sweep",
                    info.dev_id
                );
                leftovers.insert(info.dev_id);
            }
        }
    }

    #[derive(Default)]
    struct AbandonedState {
        parked: Vec<AbandonedCmd>,
        in_flight_lent: usize,
    }

    /// Bounded owner for payload-bearing control rings whose `io_uring_enter` failed after the
    /// kernel already consumed the SQE: keeps each ring and its pinned payload alive until a
    /// non-blocking poll observes the CQE, then drops both to reclaim the fd, mmaps, and buffer
    /// (board 15970).
    #[derive(Default)]
    pub(super) struct AbandonedRings(Mutex<AbandonedState>);

    pub(super) struct LentPermit<'a> {
        rings: &'a AbandonedRings,
        active: bool,
    }

    impl Drop for LentPermit<'_> {
        fn drop(&mut self) {
            if self.active {
                let mut state = self.rings.0.lock().unwrap_or_else(PoisonError::into_inner);
                state.in_flight_lent = state.in_flight_lent.saturating_sub(1);
            }
        }
    }

    impl AbandonedRings {
        fn reap_locked(state: &mut AbandonedState) -> usize {
            state.parked.retain_mut(|entry| {
                if let Some(result) = entry.ring.next_cqe() {
                    entry.reconcile_on_complete(result);
                    log::info!(
                        "cladefsd: reclaimed previously parked ublk control ring for op {:#x}",
                        entry.op
                    );
                    return false;
                }
                // Nonblocking reap. Unfinished rings stay on the abandoned list.
                let _ = entry.ring.submit_and_wait(0);
                if let Some(result) = entry.ring.next_cqe() {
                    entry.reconcile_on_complete(result);
                    log::info!(
                        "cladefsd: reclaimed previously parked ublk control ring for op {:#x}",
                        entry.op
                    );
                    return false;
                }
                true
            });
            state.parked.len()
        }

        /// Reaps any parked rings whose commands have now completed; returns remaining count.
        pub(super) fn reap(&self) -> usize {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            Self::reap_locked(&mut state)
        }

        /// Reaps completed parked rings and reserves a bounded slot against `parked + in_flight`
        /// so even concurrent failing payload-bearing commands can never exceed `MAX_ABANDONED`
        /// parked rings (board 15970, review 558 #3588).
        pub(super) fn acquire_lent(&self) -> Result<LentPermit<'_>, Errno> {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            Self::reap_locked(&mut state);
            if state.parked.len() + state.in_flight_lent >= MAX_ABANDONED {
                return Err(Errno::EBUSY);
            }
            state.in_flight_lent += 1;
            Ok(LentPermit { rings: self, active: true })
        }

        fn park(
            &self,
            mut permit: Option<LentPermit<'_>>,
            ring: Box<dyn ControlRing>,
            payload: Box<[u8]>,
            op: u32,
            add_leftovers: Option<Arc<Leftovers>>,
        ) {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(p) = permit.as_mut()
                && p.active
            {
                p.active = false;
                state.in_flight_lent = state.in_flight_lent.saturating_sub(1);
            }
            state.parked.push(AbandonedCmd { ring, payload, op, add_leftovers });
        }

        #[cfg(test)]
        pub(super) fn len(&self) -> usize {
            self.0.lock().unwrap_or_else(PoisonError::into_inner).parked.len()
        }
    }

    // Kernel rings retained for the process lifetime, outside the simulation.
    static ABANDONED: LazyLock<AbandonedRings> = LazyLock::new(AbandonedRings::default);

    /// Reaps any parked control rings whose commands completed since the last control call,
    /// reconciling any late successful `ADD_DEV` into its backend's `Leftovers`.
    pub(super) fn reap_abandoned() {
        ABANDONED.reap();
    }

    /// Submits and waits on `ring` for `op`, reclaiming or bounding ownership of `payload` and
    /// `ring` if `submit_and_wait` fails with a non-retried error (board 15970).
    pub(super) fn run_on_ring<R: ControlRing>(
        abandoned: &AbandonedRings,
        permit: Option<LentPermit<'_>>,
        mut ring: R,
        op: u32,
        payload: Box<[u8]>,
        add_leftovers: Option<Arc<Leftovers>>,
    ) -> Result<(i32, Vec<u8>), Errno> {
        let lent = !payload.is_empty();
        loop {
            if let Some(result) = ring.next_cqe() {
                return match result {
                    ..0 => Err(Errno::from_raw(result.saturating_neg())),
                    answered => Ok((answered, payload.into_vec())),
                };
            }
            match ring.submit_and_wait(1) {
                Ok(_) => {}
                // Waited for again: interrupted, or the kernel short of room for a moment.
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EINTR | libc::EAGAIN | libc::EBUSY)
                    ) => {}
                Err(err) if lent => {
                    // Check whether the kernel already posted the CQE despite returning an error
                    // from `io_uring_enter`.
                    if let Some(result) = ring.next_cqe() {
                        return match result {
                            ..0 => Err(Errno::from_raw(result.saturating_neg())),
                            answered => Ok((answered, payload.into_vec())),
                        };
                    }
                    // If the SQE is still pending in the submission queue, the kernel never
                    // consumed it and never borrowed `payload`: release both ring and payload now.
                    if ring.sq_pending() > 0 {
                        log::error!(
                            "cladefsd: a ublk control command {op:#x}: {err}: unsubmitted, \
                             releasing ring and payload"
                        );
                        return Err(errno_of(&err));
                    }
                    // The SQE was consumed and no CQE is ready yet: park bounded ownership so
                    // `payload` stays pinned until the kernel completes it and `reap()` drops
                    // both ring and payload safely (board 15970).
                    log::error!(
                        "cladefsd: a ublk control command {op:#x}: {err}: parking ring and \
                         payload until completion"
                    );
                    abandoned.park(permit, Box::new(ring), payload, op, add_leftovers);
                    return Err(errno_of(&err));
                }
                // Nothing of this process's is the kernel's for it: its ring closes, which
                // cancels it, the kernel freeing what is its own.
                Err(err) => {
                    log::error!("cladefsd: a ublk control command {op:#x}: {err}");
                    return Err(errno_of(&err));
                }
            }
        }
    }

    /// Sends the command `op` for `cmd` to `control`, its payload `payload` (what `cmd.addr`
    /// points at, if anything), blocking until the kernel answered it: what it answered and the
    /// payload, or its errno.
    ///
    /// The payload is the command's from its submission until its answer, however long the wait
    /// for it and whatever interrupts it (a signal ends a wait without the answer, hotbed review
    /// 500 #3130): the kernel writes it until then. If `io_uring_enter` fails before the kernel
    /// consumes the SQE, both ring and payload are dropped immediately; if the SQE was already
    /// consumed, bounded ownership is parked in [`ABANDONED`] and reclaimed as soon as its CQE
    /// arrives (board 15970). A command with no payload closes its ring directly (review 507
    /// #3206).
    pub(super) fn command(
        control: &File,
        op: u32,
        cmd: sys::CtrlCmd,
        payload: Vec<u8>,
    ) -> Result<(i32, Vec<u8>), Errno> {
        command_with_leftovers(control, op, cmd, payload, None)
    }

    pub(super) fn command_with_leftovers(
        control: &File,
        op: u32,
        mut cmd: sys::CtrlCmd,
        payload: Vec<u8>,
        add_leftovers: Option<Arc<Leftovers>>,
    ) -> Result<(i32, Vec<u8>), Errno> {
        let lent = !payload.is_empty();
        let permit = if lent {
            Some(ABANDONED.acquire_lent().inspect_err(|_| {
                log::error!(
                    "cladefsd: ublk control command {op:#x} refused: {MAX_ABANDONED} prior \
                     payload-bearing control rings still in flight or awaiting kernel completion"
                );
            })?)
        } else {
            ABANDONED.reap();
            None
        };
        let mut payload = payload.into_boxed_slice();
        if lent {
            cmd.len = u16::try_from(payload.len()).map_err(|_| Errno::EINVAL)?;
            cmd.addr = payload.as_mut_ptr() as u64;
        }
        let mut ring =
            IoUring::<squeue::Entry128, cqueue::Entry>::builder().build(1).map_err(|err| {
                log::warn!("cladefsd: a ublk control ring: {err}");
                errno_of(&err)
            })?;
        let mut bytes = [0u8; 80];
        bytes[..size_of::<sys::CtrlCmd>()].copy_from_slice(cmd.as_bytes());
        let entry = opcode::UringCmd80::new(types::Fd(control.as_raw_fd()), op).cmd(bytes).build();
        // SAFETY: `payload` is a boxed slice whose heap allocation never moves; `run_on_ring`
        // keeps it alive until the kernel's CQE is observed (inline or via `ABANDONED`).
        unsafe { ring.submission().push(&entry) }.map_err(|_| Errno::EIO)?;
        run_on_ring(&ABANDONED, permit, ring, op, payload, add_leftovers)
    }

    /// A command of the device `id` with nothing beside it.
    pub(super) fn of(id: u32) -> sys::CtrlCmd {
        sys::CtrlCmd { dev_id: id, queue_id: u16::MAX, ..Default::default() }
    }
}

/// The host's ublk control device, open: the host's [`Kernel`].
struct Control {
    file: File,
    shared_ino: Result<u32, Errno>,
    leftovers: Arc<Leftovers>,
    owner: Option<OwnerId>,
}

impl Control {
    /// The host's ublk control device, open: `ENOTSUP` if the host has none. What it gives up
    /// undeleted goes to `leftovers`.
    fn open(leftovers: &Arc<Leftovers>, owner: Option<OwnerId>) -> Result<Self, Errno> {
        // The real host's control device, outside the simulation.
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(CONTROL);
        let file = opened.map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => {
                log::warn!("cladefsd: mounting a disk: {CONTROL} not there: the host has no ublk");
                Errno::ENOTSUP
            }
            _ => {
                log::warn!("cladefsd: opening {CONTROL}: {err}");
                errno_of(&err)
            }
        })?;
        let shared_ino = shared_devtmpfs_inode(&file, CONTROL_DEVTMPFS_PATH);
        Ok(Self { file, shared_ino, leftovers: Arc::clone(leftovers), owner })
    }

    /// Verifies that this command FD points at the verified shared `devtmpfs` `/dev/ublk-control`
    /// inode and matches the cached `owner` claim (if any), refusing recreated/bind-mounted
    /// aliases with `EXDEV` and propagating transient `/proc` errors (review 562 #3613).
    fn verify_claimed_control(&self) -> Result<u32, Errno> {
        let ino = self.shared_ino?;
        if let Some(own) = self.owner
            && own.shared_ino != Some(ino)
        {
            return Err(Errno::EXDEV);
        }
        Ok(ino)
    }

    /// Sends the command `op` of the device `id`, with no payload.
    fn bare(&self, op: u32, id: u32) -> Result<(), Errno> {
        control::command(&self.file, op, control::of(id), Vec::new()).map(drop)
    }
}

impl Kernel for Control {
    fn leftovers(&self) -> &Arc<Leftovers> {
        &self.leftovers
    }

    fn owner(&self) -> OwnerId {
        self.owner.expect("ublk owner identity must be claimed before adding a device")
    }

    fn exclusive(&self) -> Result<impl Sized + '_, Errno> {
        self.verify_claimed_control()?;
        exclusive(&self.file)
    }

    fn add(&self, info: sys::DevInfo) -> Result<sys::DevInfo, Errno> {
        self.verify_claimed_control()?;
        let cmd = sys::CtrlCmd { dev_id: u32::MAX, queue_id: u16::MAX, ..Default::default() };
        let payload = info.as_bytes().to_vec();
        let (_, made) = control::command_with_leftovers(
            &self.file,
            sys::U_CMD_ADD_DEV,
            cmd,
            payload,
            Some(Arc::clone(&self.leftovers)),
        )?;
        sys::DevInfo::read_from_bytes(&made).map_err(|_| Errno::EIO)
    }

    fn info(&self, id: u32) -> Result<sys::DevInfo, Errno> {
        let payload = vec![0; size_of::<sys::DevInfo>()];
        let op = sys::U_CMD_GET_DEV_INFO;
        let (_, info) = control::command(&self.file, op, control::of(id), payload)?;
        sys::DevInfo::read_from_bytes(&info).map_err(|_| Errno::EIO)
    }

    fn info2(&self, id: u32) -> Result<sys::DevInfo, Errno> {
        // The path first, then room for the info, which the kernel writes past it.
        let path = char_path(id);
        let path = path.as_os_str().as_bytes();
        let mut payload = path.to_vec();
        payload.resize(path.len() + size_of::<sys::DevInfo>(), 0);
        let dev_path_len = u16::try_from(path.len()).map_err(|_| Errno::EINVAL)?;
        let cmd = sys::CtrlCmd { dev_path_len, ..control::of(id) };
        let (_, answered) = control::command(&self.file, sys::U_CMD_GET_DEV_INFO2, cmd, payload)?;
        let info = answered.get(path.len()..).ok_or(Errno::EIO)?;
        sys::DevInfo::read_from_bytes(info).map_err(|_| Errno::EIO)
    }

    fn set_params(&self, id: u32, params: sys::Params) -> Result<(), Errno> {
        let payload = params.as_bytes().to_vec();
        control::command(&self.file, sys::U_CMD_SET_PARAMS, control::of(id), payload).map(drop)
    }

    fn open_char(&self, id: u32) -> Result<File, Errno> {
        // The real host's device, outside the simulation.
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(char_path(id));
        opened.map_err(|err| {
            log::warn!("cladefsd: opening {}: {err}", char_path(id).display());
            errno_of(&err)
        })
    }

    fn start(&self, id: u32) -> Result<(), Errno> {
        let cmd = sys::CtrlCmd { data: [u64::from(std::process::id())], ..control::of(id) };
        control::command(&self.file, sys::U_CMD_START_DEV, cmd, Vec::new()).map(drop)
    }

    fn stop(&self, id: u32) -> Result<(), Errno> {
        self.bare(sys::U_CMD_STOP_DEV, id)
    }

    fn delete_async(&self, id: u32) -> Result<(), Errno> {
        self.bare(sys::U_CMD_DEL_DEV_ASYNC, id)
    }

    fn release(&self) -> Option<(u32, u32)> {
        host_kernel_release()
    }

    fn claim(&self, id: u32) -> Result<Option<File>, Errno> {
        // The real host's device, outside the simulation.
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EXCL | libc::O_CLOEXEC)
            .open(block_path(id));
        match opened {
            Ok(claim) => Ok(Some(claim)),
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) => Ok(None),
            Err(err) => {
                log::warn!("cladefsd: opening {}: {err}", block_path(id).display());
                Err(errno_of(&err))
            }
        }
    }

    fn devices(&self) -> Result<Vec<u32>, Errno> {
        // The real host's sysfs, outside the simulation.
        let entries = match std::fs::read_dir("/sys/class/ublk-char") {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                log::warn!("cladefsd: listing ublk devices: {err}");
                return Err(errno_of(&err));
            }
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                log::warn!("cladefsd: listing ublk devices: {err}");
                errno_of(&err)
            })?;
            let name = entry.file_name();
            let id = name.to_str().and_then(|name| name.strip_prefix("ublkc"));
            // A name of no device's ID is no device's.
            if let Some(id) = id.and_then(|id| id.parse::<u32>().ok()) {
                ids.push(id);
            }
        }
        Ok(ids)
    }
}

/// The queue's descriptors of its requests, mapped read-only from `/dev/ublkcN`.
struct Descriptors {
    at: std::ptr::NonNull<sys::IoDesc>,
    /// The requests mapped: the queue's depth.
    depth: u16,
    bytes: usize,
}

// SAFETY: Read-only memory of the kernel's, read with volatile reads alone.
unsafe impl Send for Descriptors {}

impl Descriptors {
    /// Queue 0's descriptors of `depth` requests on `char_dev`.
    fn map(char_dev: &File, depth: u16) -> Result<Self, Errno> {
        // SAFETY: A plain system call.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = usize::try_from(page).ok().filter(|page| *page > 0).ok_or_else(|| {
            log::warn!("cladefsd: the host's page size: {page}");
            Errno::EIO
        })?;
        let bytes = (usize::from(depth) * size_of::<sys::IoDesc>())
            .div_ceil(page)
            .checked_mul(page)
            .ok_or(Errno::EINVAL)?;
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
        Ok(Self { at, depth, bytes })
    }

    /// The request of `tag`: none past the depth mapped.
    fn get(&self, tag: u16) -> Option<sys::IoDesc> {
        if tag >= self.depth {
            return None;
        }
        // SAFETY: `tag` is below the depth mapped, whose descriptors are aligned as the kernel
        // lays them out, and alive while this is.
        Some(unsafe { self.at.as_ptr().add(usize::from(tag)).read_volatile() })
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

/// Publish a new device and clear its recycled ID under the same lock as the orphan sweep.
fn add_device<K: Kernel>(kernel: &K, info: sys::DevInfo) -> Result<sys::DevInfo, Errno> {
    let _exclusive = kernel.exclusive()?;
    let info = kernel.add(info).inspect_err(|errno| {
        log::warn!("cladefsd: adding a ublk device: {errno}");
    })?;
    // The kernel only allocates a free ID: any earlier leftover under `info.dev_id` is
    // already gone, so clear it while `exclusive` is held lest a later sweep mistake this
    // live device for it (board 16008).
    kernel.leftovers().remove(info.dev_id);
    Ok(info)
}

impl Device {
    /// Adds and starts through `kernel` a read-only device of `source`'s bytes, its reads run on
    /// the daemon's runtime: once its block device ([`block_path`]) is there. Blocks meanwhile, the
    /// kernel reading the device as it adds it: called on a blocking thread of the daemon's
    /// runtime. Its reads fail from when `starting` is cancelled. A device added whose start
    /// fails is deleted, or given up to the sweeps if that fails too (hotbed review 507 #3207).
    fn start_on<K: Kernel>(
        kernel: &K,
        source: Arc<dyn Source>,
        starting: &Starting,
    ) -> Result<Self, Errno> {
        let dev_sectors = mounted::sectors(source.size())?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|err| {
            log::error!("cladefsd: starting a ublk device off the daemon's runtime: {err}");
            Errno::EIO
        })?;
        let info = sys::DevInfo {
            nr_hw_queues: 1,
            queue_depth: DEPTH,
            max_io_buf_bytes: MAX_IO_BYTES,
            dev_id: u32::MAX,
            flags: sys::F_CMD_IOCTL_ENCODE | sys::F_USER_COPY,
            ublksrv_flags: owner_flags(kernel.owner()),
            ..Default::default()
        };
        let info = add_device(kernel, info)?;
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
                    dev_sectors,
                    ..Default::default()
                },
            };
            kernel.set_params(id, params).map_err(|errno| (errno, None))?;
            let char_dev = kernel.open_char(id).map_err(|errno| (errno, None))?;
            let served = Arc::new(Served::default());
            let (queue, shared) =
                Queue::spawn(id, char_dev, info, source, runtime, Arc::clone(&served))
                    .map_err(|errno| (errno, None))?;
            let device = Device {
                id,
                shared: Arc::clone(&shared),
                queue: Some(queue),
                served,
                stopped: false,
                deleted: false,
                abandoned: false,
                leftovers: Arc::clone(kernel.leftovers()),
            };
            // A drain stops it as it starts: its reads fail from then on, the kernel's reading of
            // it as it adds it among them, so that `START_DEV` returns whatever they waited for
            // (hotbed review 500 #3137).
            starting.on_cancel(Box::new(move || shared.stop_reads()));
            match kernel.start(id) {
                Ok(()) => Ok(device),
                Err(errno) => Err((errno, Some(device))),
            }
        })();
        let (errno, device) = match started {
            Ok(device) => return Ok(device),
            Err(failed) => failed,
        };
        log::warn!("cladefsd: starting ublk device {id}: {errno}");
        match device {
            Some(mut device) => {
                if let Err(err) = device.detach_on(kernel, true) {
                    log::warn!("cladefsd: detaching ublk device {id}: {err}");
                    device.abandon();
                }
            }
            None => {
                if let Err(err) = delete(kernel, id)
                    && !gone(err)
                {
                    log::warn!("cladefsd: deleting ublk device {id}: {err}");
                    kernel.leftovers().insert(id);
                }
            }
        }
        Err(errno)
    }

    /// Detaches it through `kernel`, as the module says: refused, `EBUSY`, while something claims
    /// its block device, unless `force`; its claim held through its stopping, so that nothing
    /// claims it between (hotbed review 500 #3133); deleted, not waited for. Forced, or its reads
    /// failing already (a detach begun, its queue failed, its start cancelled: it serves nothing a
    /// claim would keep), nothing is asked of its block device, its reads failed first, so that
    /// nothing waits for what they wait for, as an open of its block device may, the kernel reading
    /// its partitions (hotbed review 507 #3205). What it did is kept, and what failed returned, so
    /// that it is tried again from there (hotbed review 500 #3136).
    fn detach_on<K: Kernel>(&mut self, kernel: &K, force: bool) -> Result<(), Errno> {
        if !self.stopped {
            let claim = match force || self.shared.stopping.load(Ordering::Acquire) {
                true => None,
                false => Some(kernel.claim(self.id)?.ok_or(Errno::EBUSY)?),
            };
            self.shared.stop_reads();
            match kernel.stop(self.id) {
                Ok(()) => {
                    drop(claim);
                    self.leave();
                    self.stopped = true;
                }
                // Already deleted from the kernel (e.g. external `ublk del`): join our queue and
                // finish detaching so the version slot is not permanently wedged (board 16009).
                Err(errno) if gone(errno) => {
                    log::warn!(
                        "cladefsd: stopping ublk device {}: already gone ({errno})",
                        self.id
                    );
                    drop(claim);
                    self.leave();
                    self.stopped = true;
                    self.deleted = true;
                    return Ok(());
                }
                Err(errno) => {
                    log::warn!("cladefsd: stopping ublk device {}: {errno}", self.id);
                    return Err(errno);
                }
            }
        }
        if !self.deleted {
            match delete(kernel, self.id) {
                Ok(()) => self.deleted = true,
                Err(errno) if gone(errno) => {
                    log::warn!(
                        "cladefsd: deleting ublk device {}: already gone ({errno})",
                        self.id
                    );
                    self.deleted = true;
                }
                Err(errno) => {
                    log::warn!("cladefsd: deleting ublk device {}: {errno}", self.id);
                    return Err(errno);
                }
            }
        }
        Ok(())
    }

    /// Gives it up undetached: its queue's thread leaves, which lets go of what it reads (the
    /// kernel stops a device whose queue's server is gone), and the device is left to the sweeps
    /// ([`Leftovers`]).
    fn abandon(&mut self) {
        self.leave();
        self.leftovers.insert(self.id);
        self.abandoned = true;
    }

    /// Has its queue's thread leave, and waits for it.
    fn leave(&mut self) {
        self.shared.stop_reads();
        self.shared.leaving.store(true, Ordering::Release);
        self.shared.wake();
        if let Some(queue) = self.queue.take()
            && queue.join().is_err()
        {
            log::error!("cladefsd: ublk device {}'s queue panicked", self.id);
        }
    }
}

impl mounted::Device for Device {
    fn path(&self) -> PathBuf {
        block_path(self.id)
    }

    fn served(&self) -> &Served {
        &self.served
    }

    fn failed(&self) -> Option<Errno> {
        match self.shared.failed.load(Ordering::Acquire) {
            // Its reads failing: a detach began taking it away (hotbed review 507 #3203), or its
            // start was cancelled.
            0 if self.shared.stopping.load(Ordering::Acquire) => Some(Errno::ENODEV),
            0 => None,
            errno => Some(Errno::from_raw(errno)),
        }
    }

    fn detach(&mut self, force: bool) -> Result<(), Errno> {
        let control = Control::open(&self.leftovers, None)?;
        self.detach_on(&control, force)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if self.deleted || self.abandoned {
            return;
        }
        log::error!("cladefsd: ublk device {} dropped attached: detaching it", self.id);
        if let Err(errno) = mounted::Device::detach(self, true) {
            log::error!("cladefsd: detaching ublk device {}: {errno}", self.id);
            self.abandon();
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

/// What a tag's command completing says ([`completion`]).
#[derive(Debug, PartialEq, Eq)]
enum Completion {
    /// A request taken: its descriptor says what.
    Request,
    /// Its fetch taken back as the queue stops: no request comes for it.
    Gone,
    /// Refused, or taken back from a queue not stopping: the queue fails, as the kernel may hold a
    /// request of its waiting for an answer that comes no more (hotbed review 507 #3210).
    Failed(Errno),
}

/// What a tag's command (a fetch, or an answer and a fetch) completing with `result` says, its
/// queue stopping or not.
fn completion(result: i32, stopping: bool) -> Completion {
    match result {
        sys::IO_RES_OK => Completion::Request,
        sys::IO_RES_ABORT if stopping => Completion::Gone,
        ..0 => Completion::Failed(Errno::from_raw(result.saturating_neg())),
        // Above 0 only with `UBLK_F_NEED_GET_DATA`, never asked.
        _ => Completion::Failed(Errno::EPROTO),
    }
}

/// The user data of the ring's poll of its eventfd: past every tag's.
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
    /// The reads in flight, by tag, aborted as the device stops, or as the queue goes.
    reads: Vec<Option<tokio::task::AbortHandle>>,
    generation: u64,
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
        let shared = Shared::new()?;
        let depth = info.queue_depth;
        let descriptors = Descriptors::map(&char_dev, depth)?;
        // Each tag's command and the eventfd's poll at once, at most.
        let ring = IoUring::builder().build(u32::from(depth) + 1).map_err(|err| {
            log::warn!("cladefsd: ublk device {id}'s ring: {err}");
            errno_of(&err)
        })?;
        let size = source.size();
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
            // A lost startup channel fails queue creation.
            Err(_) => {
                drop(thread.join());
                Err(Errno::EIO)
            }
        }
    }

    /// Fetches every tag's request, says so on `ready` (or why not), then serves them until the
    /// device is gone ([`Shared::leaving`]) and nothing is in flight; then closes its ring, which
    /// cancels its fetches. A ring that fails fails the queue ([`Queue::fail`]).
    fn run(mut self, ready: std::sync::mpsc::SyncSender<Result<(), Errno>>) {
        let fetched = self.fetch_all();
        // The starter waits for it, unless its thread failed to start: then nothing does.
        if ready.send(fetched).is_err() || fetched.is_err() {
            return;
        }
        loop {
            if self.shared.leaving.load(Ordering::Acquire) && !self.in_flight() {
                // What it answered last goes before its ring closes.
                if let Err(errno) = self.submit_all() {
                    log::warn!("cladefsd: ublk device {}'s ring: {errno}", self.id);
                }
                break;
            }
            match self.ring.submit_and_wait(1) {
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EINTR | libc::EAGAIN | libc::EBUSY)
                    ) =>
                {
                    if self.ring.completion().is_empty() {
                        continue;
                    }
                }
                Err(err) => {
                    log::error!("cladefsd: ublk device {}'s ring: {err}", self.id);
                    self.fail(errno_of(&err));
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
                // A command refused or full ring failed it: leave without copying further reads.
                if self.shared.failed.load(Ordering::Acquire) != 0 {
                    break;
                }
            }
            // A command refused failed it: it leaves its ring, as one whose ring fails.
            if self.shared.failed.load(Ordering::Acquire) != 0 {
                break;
            }
        }
        log::info!("cladefsd: ublk device {}'s queue left", self.id);
    }

    /// Fails the queue, its ring failing with `errno`, or a command of its refused: said to its
    /// device ([`mounted::Device::failed`]), which the daemon then mounts anew, and its reads
    /// aborted (hotbed review 500 #3139); the kernel fails the requests it has as its thread goes.
    fn fail(&mut self, errno: Errno) {
        self.shared.failed.store(errno.raw().max(1), Ordering::Release);
        self.shared.stop_reads();
        self.abort_reads();
    }

    /// Aborts the reads in flight, whose answers nothing takes any more.
    fn abort_reads(&mut self) {
        for read in self.reads.iter_mut().filter_map(Option::take) {
            read.abort();
        }
    }

    /// Whether a read is in flight: none answered, the queue leaves only once there is none.
    fn in_flight(&self) -> bool {
        self.tags.iter().any(|tag| matches!(tag, Tag::Reading(_)))
    }

    /// Submits every pending SQE on the queue's ring, retrying `EINTR` and partial submits
    /// (board 16012).
    fn submit_all(&mut self) -> Result<(), Errno> {
        while !self.ring.submission().is_empty() {
            match self.ring.submit() {
                Ok(0) if !self.ring.submission().is_empty() => return Err(Errno::EIO),
                Ok(_) => {}
                Err(err) if err.raw_os_error() == Some(libc::EINTR) => continue,
                Err(err) => return Err(errno_of(&err)),
            }
        }
        Ok(())
    }

    /// Pushes `entry` to the ring: flushes pending submissions if full, and fails the queue if an
    /// entry still cannot be queued rather than silently dropping a tag or wake poll (board 16012).
    fn push(&mut self, entry: squeue::Entry) {
        // SAFETY: No entry of the queue's points at memory of this process's: a tag's commands
        // copy their data with `pwrite` (user copy), and the eventfd's poll has no buffer.
        if unsafe { self.ring.submission().push(&entry) }.is_ok() {
            return;
        }
        if let Err(errno) = self.submit_all() {
            log::error!("cladefsd: ublk device {}'s ring full and submit failed: {errno}", self.id);
            self.fail(errno);
            return;
        }
        // SAFETY: Same as above; pending SQEs were just submitted.
        if unsafe { self.ring.submission().push(&entry) }.is_err() {
            log::error!("cladefsd: ublk device {}'s ring full", self.id);
            self.fail(Errno::EIO);
        }
    }

    /// Polls the eventfd: what wakes the queue. No buffer of the queue's is the kernel's for it,
    /// so that nothing is freed under the kernel as the queue goes, its poll still with it (hotbed
    /// review 500 #3131).
    fn poll_wake(&mut self) {
        let poll = opcode::PollAdd::new(types::Fd(self.shared.wake.as_raw_fd()), libc::POLLIN as _);
        self.push(poll.build().user_data(WAKE));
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

    /// Fetches every tag's first request, and polls the eventfd: `Err` if the kernel refused any.
    fn fetch_all(&mut self) -> Result<(), Errno> {
        for tag in 0..self.tags.len() as u16 {
            let entry = self.command(sys::U_IO_FETCH_REQ, tag, -1);
            self.push(entry);
        }
        self.poll_wake();
        let failed = self.shared.failed.load(Ordering::Acquire);
        if failed != 0 {
            return Err(Errno::from_raw(failed));
        }
        self.submit_all().inspect_err(|errno| {
            log::warn!("cladefsd: ublk device {}'s fetches: {errno}", self.id);
        })?;
        // A fetch refused completes as it is submitted; one taken, only with its request.
        let refused = self.ring.completion().map(|cqe| cqe.result()).find(|result| *result < 0);
        match refused {
            Some(result) => {
                let errno = Errno::from_raw(result.saturating_neg());
                log::warn!("cladefsd: ublk device {}'s fetch refused: {errno}", self.id);
                Err(errno)
            }
            None => Ok(()),
        }
    }

    /// The eventfd's poll done, `result`: takes what woke it, answers the reads done, and polls
    /// it again.
    fn woken(&mut self, result: i32) {
        if result < 0 {
            log::warn!(
                "cladefsd: ublk device {}'s eventfd: {}",
                self.id,
                Errno::from_raw(result.saturating_neg())
            );
        }
        self.shared.woken();
        let done =
            std::mem::take(&mut *self.shared.done.lock().unwrap_or_else(PoisonError::into_inner));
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
            self.poll_wake();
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
    fn answer_read(&mut self, tag: u16, read: Result<ReadData, Errno>) {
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

    /// `tag`'s command completed with `result` ([`completion`]): a request taken, its fetch taken
    /// back, or the queue failed.
    fn taken(&mut self, tag: u16, result: i32) {
        if usize::from(tag) >= self.tags.len() {
            log::error!("cladefsd: ublk device {}: a completion of tag {tag}", self.id);
            return;
        }
        match completion(result, self.shared.stopping.load(Ordering::Acquire)) {
            Completion::Request => self.request(tag),
            Completion::Gone => self.tags[usize::from(tag)] = Tag::Gone,
            Completion::Failed(errno) => {
                log::error!(
                    "cladefsd: ublk device {}: tag {tag}'s command failed: {errno}: its queue fails",
                    self.id
                );
                self.tags[usize::from(tag)] = Tag::Gone;
                self.fail(errno);
            }
        }
    }

    /// `tag`'s request, taken: a read starts on the runtime, what else is answered at once.
    fn request(&mut self, tag: u16) {
        let Some(desc) = self.descriptors.get(tag) else {
            log::error!(
                "cladefsd: ublk device {}: a request of tag {tag}, past its depth",
                self.id
            );
            return self.answer(tag, -libc::EINVAL);
        };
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
                let abort = spawn_read(
                    &self.runtime,
                    Arc::clone(&self.source),
                    Arc::clone(&self.shared),
                    tag,
                    generation,
                    offset,
                    len,
                );
                self.reads[usize::from(tag)] = Some(abort);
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

/// Runs a single ublk read request on `runtime` and publishes its outcome to `shared`. A drop guard
/// ensures an unwinding panic still completes the tag with `EIO` instead of hanging the kernel's
/// block request forever, while `Shared::finish_read` drops `ReadData` immediately if reads have
/// already been stopped (board 16010).
fn spawn_read(
    runtime: &tokio::runtime::Handle,
    source: Arc<dyn Source>,
    shared: Arc<Shared>,
    tag: u16,
    generation: u64,
    offset: u64,
    len: u64,
) -> tokio::task::AbortHandle {
    struct CompleteOnDrop {
        shared: Arc<Shared>,
        tag: u16,
        generation: u64,
        armed: bool,
    }
    impl Drop for CompleteOnDrop {
        fn drop(&mut self) {
            if self.armed {
                self.shared.finish_read(self.tag, self.generation, Err(Errno::EIO));
            }
        }
    }
    let read = runtime.spawn(async move {
        let mut guard =
            CompleteOnDrop { shared: Arc::clone(&shared), tag, generation, armed: true };
        let read =
            source.read(offset, len as u32).await.and_then(|data| match data.len() as u64 == len {
                true => Ok(data),
                false => {
                    log::error!("cladefsd: a mounted disk read {} bytes of {len}", data.len());
                    Err(Errno::EIO)
                }
            });
        guard.armed = false;
        shared.finish_read(tag, generation, read);
    });
    read.abort_handle()
}

impl Drop for Queue {
    fn drop(&mut self) {
        // Their answers taken by nothing, whichever way the queue goes: a dropped handle cancels
        // no task (hotbed review 500 #3139), and buffered reads must release their in-flight
        // reservations rather than lingering while `Device` keeps `Shared` alive (board 16010).
        self.shared.stop_reads();
        self.abort_reads();
    }
}

/// Deletes through `kernel` the devices this daemon gave up undeleted ([`Leftovers`]), those still
/// its own (the daemon of process `own`'s); then those a cladefs daemon added ([`owner_flags`])
/// whose process is gone, by `alive`, as a daemon killed leaves them: what the kernel stopped, but
/// keeps until deleted. Those of a process alive (this one's, another daemon's, one adding a device
/// now) stay. Holds the host's devices meanwhile ([`exclusive`]); deletes without waiting for what
/// has a device open still, a filesystem left mounted on it (hotbed review 500 #3135). How many it
/// deleted; `Err` if any it found couldn't be looked at or deleted, after trying every other.
/// Blocks: called on a blocking thread.
#[cfg(all(test, feature = "shuttle"))]
fn sweep_on<K: Kernel>(
    kernel: &K,
    own: Option<OwnerId>,
    own_pid: u32,
    is_alive: impl Fn(Owner) -> Result<bool, Errno>,
) -> Result<usize, Errno> {
    sweep_on_with(kernel, own, own_pid, is_alive).0
}

/// Sweeps leftovers and orphans under `kernel.exclusive()`, returning both the sweep result and
/// whether any `DEL_DEV_ASYNC` call returned `ENOTSUP` (even if an earlier device failed
/// inspection with another error; review 549 #3545). Callers update `Probed` only AFTER this
/// returns and drops the flock to avoid inverting `Probed` -> `exclusive` lock order (review 551
/// #3552).
fn sweep_on_with<K: Kernel>(
    kernel: &K,
    own: Option<OwnerId>,
    own_pid: u32,
    is_alive: impl Fn(Owner) -> Result<bool, Errno>,
) -> (Result<usize, Errno>, bool) {
    let _exclusive = match kernel.exclusive() {
        Ok(exclusive) => exclusive,
        Err(errno) => return (Err(errno), false),
    };
    let (mut swept, mut failed, mut async_unsupported) = (0, None, false);
    for id in kernel.leftovers().ids() {
        match inspect(kernel, id) {
            Ok(info) if own.is_some() && owner_of(info.ublksrv_flags) == own.map(Owner::Token) => {
                // Only remove local leftovers when our owner identity is backed by a verified
                // shared control inode; two unverified `(None, token)` owners could collide on a
                // recycled device ID (board 16044).
                if own.is_none_or(|o| o.shared_ino.is_none()) {
                    failed.get_or_insert(Errno::EXDEV);
                    continue;
                }
                match remove(kernel, id) {
                    Ok(()) => {
                        kernel.leftovers().remove(id);
                        swept += 1;
                    }
                    Err(errno) => {
                        if errno == Errno::ENOTSUP {
                            async_unsupported = true;
                        }
                        failed.get_or_insert(errno);
                    }
                }
            }
            // Deleted since it was left, its ID another's now, or none's.
            Ok(_) => kernel.leftovers().remove(id),
            Err(errno) if gone(errno) => kernel.leftovers().remove(id),
            Err(errno) => {
                log::warn!("cladefsd: ublk device {id}'s info: {errno}");
                failed.get_or_insert(errno);
            }
        }
    }
    let devices = match kernel.devices() {
        Ok(devices) => devices,
        Err(errno) => return (Err(errno), async_unsupported),
    };
    for id in devices {
        let info = match inspect(kernel, id) {
            Ok(info) => info,
            Err(errno) if gone(errno) => continue,
            Err(errno) => {
                log::warn!("cladefsd: ublk device {id}'s info: {errno}");
                failed.get_or_insert(errno);
                continue;
            }
        };
        let owner = match orphaned(&info, own, own_pid, &is_alive) {
            Ok(Some(owner)) => owner,
            Ok(None) => continue,
            Err(errno) => {
                log::warn!("cladefsd: checking ublk device {id}'s owner: {errno}");
                failed.get_or_insert(errno);
                continue;
            }
        };
        log::warn!("cladefsd: deleting ublk device {id}, left by {owner:?} gone");
        match remove(kernel, id) {
            Ok(()) => swept += 1,
            Err(errno) => {
                if errno == Errno::ENOTSUP {
                    async_unsupported = true;
                }
                failed.get_or_insert(errno);
            }
        }
    }
    (failed.map_or(Ok(swept), Err), async_unsupported)
}

/// Stops and deletes through `kernel` the device `id`, left: stopped already, as the kernel stops a
/// device whose server is gone, and deleting stops it too.
fn remove<K: Kernel>(kernel: &K, id: u32) -> Result<(), Errno> {
    if let Err(errno) = kernel.stop(id) {
        // Deleting it stops it all the same: what fails that is returned.
        log::warn!("cladefsd: stopping ublk device {id}: {errno}");
    }
    delete(kernel, id).inspect_err(|errno| {
        log::warn!("cladefsd: deleting ublk device {id}: {errno}");
    })
}

/// Whether the process `pid` is alive, in the host's processes: one never started (0) is not.
fn alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
    if pid <= 0 {
        return false;
    }
    // SAFETY: A plain system call, sending no signal.
    let sent = unsafe { libc::kill(pid, 0) };
    sent == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests;
