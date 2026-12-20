// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux userfaultfd UAPI constants, ABI structures, `/dev/userfaultfd` opening, ioctl wrapper,
//! and eventfd waker.

use super::*;

// From `include/uapi/linux/userfaultfd.h`.
pub(super) const UFFD_API: u64 = 0xaa;
pub(super) const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
pub(super) const UFFD_PAGEFAULT_FLAG_WRITE: u64 = 1 << 0;
pub(super) const UFFD_PAGEFAULT_FLAG_WP: u64 = 1 << 1;
pub(super) const UFFD_FEATURE_THREAD_ID: u64 = 1 << 8;
pub(super) const UFFD_FEATURE_WP_HUGETLBFS_SHMEM: u64 = 1 << 12;
pub(super) const UFFDIO_REGISTER_MODE_MISSING: u64 = 1 << 0;
pub(super) const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
pub(super) const UFFDIO_WRITEPROTECT_MODE_WP: u64 = 1 << 0;

pub(super) const fn ioc(dir: u64, nr: u64, size: usize) -> u64 {
    (dir << 30) | ((size as u64) << 16) | (0xaa << 8) | nr
}
pub(super) const IOC_NONE: u64 = 0;
pub(super) const IOC_READ: u64 = 2;
pub(super) const IOC_READ_WRITE: u64 = 3;
pub(super) const USERFAULTFD_IOC_NEW: u64 = ioc(IOC_NONE, 0x00, 0);
pub(super) const UFFDIO_API: u64 = ioc(IOC_READ_WRITE, 0x3f, size_of::<UffdioApi>());
pub(super) const UFFDIO_REGISTER: u64 = ioc(IOC_READ_WRITE, 0x00, size_of::<UffdioRegister>());
pub(super) const UFFDIO_WAKE: u64 = ioc(IOC_READ, 0x02, size_of::<UffdioRange>());
pub(super) const UFFDIO_WRITEPROTECT: u64 =
    ioc(IOC_READ_WRITE, 0x06, size_of::<UffdioWriteprotect>());

#[repr(C)]
pub(super) struct UffdioApi {
    pub(super) api: u64,
    pub(super) features: u64,
    pub(super) ioctls: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct UffdioRange {
    pub(super) start: u64,
    pub(super) len: u64,
}

#[repr(C)]
pub(super) struct UffdioRegister {
    pub(super) range: UffdioRange,
    pub(super) mode: u64,
    pub(super) ioctls: u64,
}

#[repr(C)]
pub(super) struct UffdioWriteprotect {
    pub(super) range: UffdioRange,
    pub(super) mode: u64,
}

/// `struct uffd_msg`, for page faults.
#[repr(C)]
pub(super) struct UffdMsg {
    pub(super) event: u8,
    pub(super) reserved1: u8,
    pub(super) reserved2: u16,
    pub(super) reserved3: u32,
    pub(super) flags: u64,
    pub(super) address: u64,
    pub(super) ptid: u32,
    pub(super) reserved4: u32,
}

const _: () = assert!(size_of::<UffdMsg>() == 32);

/// A new event file descriptor, which does not block reads.
pub(super) fn event_fd() -> Result<File, Error> {
    // SAFETY: Creates an event file descriptor, which is owned below.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(Error::new(std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` was just created, and is owned here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Wakes the fault thread by signalling an event file descriptor it polls.
pub(super) struct EventFdWaker(pub(super) File);

impl EventFdWaker {
    /// Clears the signal, once the thread has woken.
    pub(super) fn reset(&self) {
        let mut count = [0u8; 8];
        // A read fails with `EAGAIN` if a racing reset cleared the signal first.
        let _ = (&self.0).read(&mut count);
    }
}

impl Wake for EventFdWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // A write fails with `EAGAIN` only if the counter would overflow, when it is signalled.
        let _ = (&self.0).write(&1u64.to_ne_bytes());
    }
}

/// The device userfaultfds are made through, whose permissions grant handling faults taken in the
/// kernel, where the system call needs the `vm.unprivileged_userfaultfd` sysctl or CAP_SYS_PTRACE
/// (and the VMM's seccomp filter refuses it).
pub(super) const USERFAULTFD_DEVICE: &str = "/dev/userfaultfd";

/// cladefs: whether this process can make the userfaultfds DAX windows take their faults through:
/// opens `/dev/userfaultfd`, as each window's second stage does, failing as it would, saying what
/// the host lacks. For a VMM to call as it makes a device with a window, so that a host without it
/// fails the VM as it is set up, not as its guest activates the device (TASK-308).
pub fn userfaultfd_accessible() -> Result<(), Error> {
    open_device(Path::new(USERFAULTFD_DEVICE)).map(drop)
}

/// Opens the userfaultfd device at `path`, for reading and writing, or says why it can't: which
/// device, the error, and what gives a process access to it.
pub(super) fn open_device(path: &Path) -> Result<File, Error> {
    File::options().read(true).write(true).open(path).map_err(|err| {
        let (uid, gid) = host_ids();
        Error::new(anyhow::anyhow!(
            "{}: {err}: a DAX window takes its guest's faults, KVM's among them, through it, which \
             this process (uid {uid}, gid {gid}) needs read and write access to: give it the \
             device's group or mode (a udev rule: KERNEL==\"userfaultfd\", GROUP=\"kvm\", \
             MODE=\"0660\"), or an ACL (setfacl -m u:USER:rw), or, in a jail, the device node in \
             it; vm.unprivileged_userfaultfd serves no VMM, as it is for the userfaultfd(2) system \
             call, which the VMM's seccomp filter refuses",
            path.display()
        ))
    })
}

/// This process's effective uid and gid as the host has them, who a device's access is granted
/// to: a VMM in a user namespace, as the guest tests' runner starts it, is root in its own.
pub(super) fn host_ids() -> (u32, u32) {
    // SAFETY: Neither has preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let outside = |id, map| {
        // Reading procfs user-namespace ID maps runs outside the simulation.
        let map = std::fs::read_to_string(map).unwrap_or_default();
        host_id(id, &map).unwrap_or(id)
    };
    (outside(uid, "/proc/self/uid_map"), outside(gid, "/proc/self/gid_map"))
}

/// `id` of this user namespace as its parent has it, by the namespace's `map` (uid_map's or
/// gid_map's lines: `INSIDE OUTSIDE COUNT`), if the map holds it.
pub(super) fn host_id(id: u32, map: &str) -> Option<u32> {
    map.lines().find_map(|line| {
        // A field not a number: not a line of the map's.
        let fields: Vec<u64> =
            line.split_whitespace().map(|field| field.parse().ok()).collect::<Option<_>>()?;
        let [inside, outside, count] = fields[..] else { return None };
        let id = u64::from(id);
        // An ID past a u32: not one the map gives.
        (inside..inside + count).contains(&id).then(|| u32::try_from(outside + id - inside).ok())?
    })
}

/// Opens a userfaultfd that handles faults taken in the kernel as well as in user mode, through
/// `/dev/userfaultfd` alone.
pub(super) fn open_userfaultfd() -> Result<OwnedFd, Error> {
    let device = open_device(Path::new(USERFAULTFD_DEVICE))?;
    let flags = libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: Creates a userfaultfd, which is owned below.
    let fd = unsafe { libc::ioctl(device.as_raw_fd(), USERFAULTFD_IOC_NEW as _, flags) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(Error::new(
            anyhow::Error::new(err).context(format!("{USERFAULTFD_DEVICE}: USERFAULTFD_IOC_NEW")),
        ));
    }
    // SAFETY: `fd` was just created, and is owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Issues userfaultfd ioctl `request` with `arg`.
pub(super) fn ioctl<T>(uffd: &OwnedFd, request: u64, arg: &mut T) -> std::io::Result<()> {
    // SAFETY: `arg` is the structure `request` takes.
    if unsafe { libc::ioctl(uffd.as_raw_fd(), request as _, arg as *mut T) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
