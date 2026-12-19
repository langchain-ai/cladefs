// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Each confined process's allowlist, by role, and [`confine`], which holds the process to it.
//!
//! Every role starts from what a threaded Rust process does with what it already holds (I/O on
//! open descriptors, memory, its own threads, signals to itself, clocks), and adds what its own
//! work needs. No role names a call that takes a path (`openat`, `stat`, `execve`, `bind`, ...),
//! makes a socket but an `AF_UNIX` stream or sequenced-packet pair, connects one, starts a
//! process (`clone` without
//! `CLONE_THREAD`, or with a namespace's flag; `clone3`, whose flags a filter can't read, fails
//! with `ENOSYS`, for the C library to fall back to `clone`), traces or reads another process,
//! mounts, or changes its credentials; `fcntl`, `ioctl` and `prctl` are held to the commands that
//! touch nothing but the caller (no `F_SETOWN`, which would aim `SIGIO` at another process; no
//! `TIOCSTI`).

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::filter::{self, Rule, Test, allow, allow_if, fail};
use crate::trap;
use std::io;
use std::os::fd::RawFd;

/// What a confined process is, and so what it may still do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `cladefs-unkernel-dax`, once its files are open (its VM socket, its initrd, its vsock and
    /// DAX-read sockets) and before its guest boots: the guest's host loop and its DAX faults,
    /// the wire client's sealed transfer buffer, and on x86-64 `wasm2c`'s segment base for linear
    /// memory (`ARCH_SET_GS`, `ARCH_GET_GS`).
    DaxHelper,
    /// `cladefs-gofer`, once its endpoint is open and its helper spawned (before the guest's
    /// first word): LISAFS and `flipcall` on what it holds (sealed shared-memory channels,
    /// `SCM_RIGHTS`), `accept` on `listener` alone, signals to its `helper` through its pidfd
    /// alone (no `kill` by pid, which a pid reused once the helper is gone would aim at another
    /// process), and reaping its own children.
    Gofer {
        /// A pidfd of the gofer's `cladefs-unkernel-dax`, open for as long as the gofer runs.
        helper: RawFd,
        /// Its listening socket (`--listen`), if it has one.
        listener: Option<RawFd>,
    },
}

impl Role {
    /// The allowlist of process `pid` in this role.
    pub(crate) fn rules(self, pid: libc::pid_t) -> Vec<Rule> {
        let mut rules = base(pid);
        match self {
            Self::DaxHelper => {
                #[cfg(target_arch = "x86_64")]
                rules.extend([
                    allow_if(libc::SYS_arch_prctl, &[Test::Is(0, ARCH_SET_GS)]),
                    allow_if(libc::SYS_arch_prctl, &[Test::Is(0, ARCH_GET_GS)]),
                ]);
            }
            Self::Gofer { helper, listener } => {
                rules.extend([
                    allow_if(libc::SYS_pidfd_send_signal, &[Test::Is(0, helper as u32)]),
                    allow(libc::SYS_wait4),
                    allow(libc::SYS_waitid),
                ]);
                if let Some(listener) = listener {
                    let on_listener = [Test::Is(0, listener as u32)];
                    rules.push(allow_if(libc::SYS_accept4, &on_listener));
                    #[cfg(target_arch = "x86_64")]
                    rules.push(allow_if(libc::SYS_accept, &on_listener));
                }
            }
        }
        rules
    }
}

#[cfg(target_arch = "x86_64")]
const ARCH_SET_GS: u32 = 0x1001;
#[cfg(target_arch = "x86_64")]
const ARCH_GET_GS: u32 = 0x1004;

/// A socket's type among the flags beside it (`SOCK_CLOEXEC`, `SOCK_NONBLOCK`) in `socket` and
/// `socketpair`'s second argument (`SOCK_TYPE_MASK`, `include/linux/net.h`).
const SOCK_TYPE_MASK: u32 = 0xf;

/// The `clone` flags of a namespace, or of tracing: a thread is started with none of them.
const CLONE_NAMESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_PTRACE
    | libc::CLONE_UNTRACED) as u32;

/// What every confined process does with what it holds; `pid` is its own.
fn base(pid: libc::pid_t) -> Vec<Rule> {
    use libc::*;
    let mut rules = vec![
        // I/O on descriptors already open, and closing them.
        allow(SYS_read),
        allow(SYS_write),
        allow(SYS_readv),
        allow(SYS_writev),
        allow(SYS_pread64),
        allow(SYS_pwrite64),
        allow(SYS_lseek),
        allow(SYS_close),
        allow(SYS_fstat),
        allow(SYS_dup),
        allow(SYS_dup3),
        allow(SYS_ppoll),
        allow(SYS_epoll_create1),
        allow(SYS_epoll_ctl),
        allow(SYS_epoll_pwait),
        allow(SYS_eventfd2),
        allow(SYS_pipe2),
        // `fcntl`'s commands on the caller's own descriptors and seals.
        allow_if(SYS_fcntl, &[Test::Is(1, F_DUPFD as u32)]),
        allow_if(SYS_fcntl, &[Test::Is(1, F_DUPFD_CLOEXEC as u32)]),
        allow_if(SYS_fcntl, &[Test::Is(1, F_GETFD as u32)]),
        allow_if(SYS_fcntl, &[Test::Is(1, F_SETFD as u32)]),
        allow_if(SYS_fcntl, &[Test::Is(1, F_GETFL as u32)]),
        allow_if(SYS_fcntl, &[Test::Is(1, F_SETFL as u32)]),
        allow_if(SYS_fcntl, &[Test::Is(1, F_ADD_SEALS as u32)]),
        allow_if(SYS_fcntl, &[Test::Is(1, F_GET_SEALS as u32)]),
        // `ioctl`'s requests on the caller's own descriptors alone: whether one is a terminal
        // (`isatty`, which the C library's standard streams ask on their first write), its size
        // (the guest's console asks its standard output's), and making one non-blocking (std's
        // `set_nonblocking`). No other: `TIOCSTI` types into a terminal.
        allow_if(SYS_ioctl, &[Test::Is(1, TCGETS as u32)]),
        allow_if(SYS_ioctl, &[Test::Is(1, TIOCGWINSZ as u32)]),
        allow_if(SYS_ioctl, &[Test::Is(1, FIONBIO as u32)]),
        // Messages and `SCM_RIGHTS` on sockets already connected, and the `AF_UNIX` pairs of
        // wakes and channels: stream or sequenced-packet pairs alone, which send to their peer
        // whatever address a message names. A datagram socket, a pair's end included, sends to
        // any socket an address names: a host's `/dev/log`, an abstract name.
        allow(SYS_sendmsg),
        allow(SYS_recvmsg),
        allow(SYS_sendto),
        allow(SYS_recvfrom),
        allow(SYS_shutdown),
        allow(SYS_getsockopt),
        allow(SYS_setsockopt),
        allow_if(
            SYS_socketpair,
            &[Test::Is(0, AF_UNIX as u32), Test::Masked(1, SOCK_TYPE_MASK, SOCK_STREAM as u32)],
        ),
        allow_if(
            SYS_socketpair,
            &[Test::Is(0, AF_UNIX as u32), Test::Masked(1, SOCK_TYPE_MASK, SOCK_SEQPACKET as u32)],
        ),
        // Memory, and sealed memory files of its own (transfer buffers, shared channels).
        allow(SYS_mmap),
        allow(SYS_munmap),
        allow(SYS_mremap),
        allow(SYS_mprotect),
        allow(SYS_madvise),
        allow(SYS_brk),
        allow(SYS_memfd_create),
        allow(SYS_ftruncate),
        // Its own threads and their names, never a process or a namespace.
        allow_if(SYS_clone, &[Test::Has(0, CLONE_THREAD as u32), Test::Lacks(0, CLONE_NAMESPACES)]),
        filter::Rule { nr: SYS_clone3, tests: Vec::new(), action: fail(ENOSYS) },
        allow(SYS_futex),
        allow(SYS_set_robust_list),
        allow(SYS_rseq),
        allow(SYS_sched_yield),
        allow(SYS_sched_getaffinity),
        allow(SYS_getpid),
        allow(SYS_gettid),
        allow_if(SYS_prctl, &[Test::Is(0, PR_SET_NAME as u32)]),
        allow_if(SYS_prctl, &[Test::Is(0, PR_GET_NAME as u32)]),
        // Signals: its handlers, stacks and masks, and raising one on itself (`abort`).
        allow(SYS_rt_sigaction),
        allow(SYS_rt_sigprocmask),
        allow(SYS_rt_sigreturn),
        // A sleep or wait a signal handler interrupted, which the kernel resumes as this call.
        allow(SYS_restart_syscall),
        allow(SYS_sigaltstack),
        allow_if(SYS_tgkill, &[Test::Is(0, pid as u32)]),
        // Clocks, sleeping, entropy, and leaving.
        allow(SYS_clock_gettime),
        allow(SYS_clock_getres),
        allow(SYS_gettimeofday),
        allow(SYS_nanosleep),
        allow(SYS_clock_nanosleep),
        allow(SYS_getrandom),
        allow(SYS_exit),
        allow(SYS_exit_group),
    ];
    // The calls x86-64 keeps beside their `*at`/`p*` forms, which aarch64 has alone.
    #[cfg(target_arch = "x86_64")]
    rules.extend([allow(SYS_poll), allow(SYS_epoll_wait), allow(SYS_dup2), allow(SYS_pipe)]);
    rules
}

/// Holds every thread of this process, for as long as it lives, to `role`'s allowlist (see the
/// module's documentation), and sets `PR_SET_NO_NEW_PRIVS`. A refused call fails with `EPERM`
/// and is reported on standard error, or kills the process with [`crate::STRICT_ENV`] set.
///
/// A failure is the caller's to fail hard on: a process never goes on unconfined because
/// confining it failed.
pub fn confine(role: Role) -> io::Result<()> {
    // SAFETY: `getpid` has no preconditions.
    let pid = unsafe { libc::getpid() };
    let program = filter::program(&role.rules(pid))?;
    trap::install(std::env::var_os(crate::STRICT_ENV).is_some())?;
    filter::install(&program, true)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests;
