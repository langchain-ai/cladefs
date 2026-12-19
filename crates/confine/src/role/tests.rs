// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Each role's allowlist, run by the kernel: every escape a compromised process would want is
//! made twice, in a child left unconfined (where it reaches the kernel, which answers it), and in
//! a child confined to the role (where it is refused); and what the role's work needs passes.

use super::*;
use crate::{REFUSAL_MARKER, STRICT_ENV};
use std::io::Read as _;
use std::os::fd::{FromRawFd as _, OwnedFd};

type Call = fn() -> libc::c_long;

/// What a call got: `0` when it succeeded, or `-errno`.
fn outcome(rc: libc::c_long) -> libc::c_long {
    // SAFETY: Reads this thread's errno.
    if rc < 0 { -libc::c_long::from(unsafe { *libc::__errno_location() }) } else { 0 }
}

/// An escape or a need: what the call gets in an unconfined process (`None`: it would disturb the
/// probes after it, or the host decides), and confined.
struct Probe {
    name: &'static str,
    call: Call,
    open: Option<libc::c_long>,
    confined: libc::c_long,
}

const EPERM: libc::c_long = -(libc::EPERM as libc::c_long);
const EBADF: libc::c_long = -(libc::EBADF as libc::c_long);
const ENOENT: libc::c_long = -(libc::ENOENT as libc::c_long);
const ESRCH: libc::c_long = -(libc::ESRCH as libc::c_long);
const EINVAL: libc::c_long = -(libc::EINVAL as libc::c_long);
const ENOSYS: libc::c_long = -(libc::ENOSYS as libc::c_long);
const ECHILD: libc::c_long = -(libc::ECHILD as libc::c_long);
const EOPNOTSUPP: libc::c_long = -(libc::EOPNOTSUPP as libc::c_long);

/// `F_SETSIG` (`include/uapi/asm-generic/fcntl.h`), which `libc` does not name.
const F_SETSIG: libc::c_int = 10;

/// A descriptor no probe's process has open.
const NOT_OPEN: libc::c_int = 1001;
/// A pid no process has, the confined probes' own as far as their rules know.
const NOT_A_PROCESS: libc::pid_t = 0x3fff_fff1;

/// The listener the gofer's role is given, not open either: `accept4` on it reaches the kernel.
const LISTENER: libc::c_int = 1000;

/// The probes' parent: this test process, whose pid each probe uses as set before its fork, as
/// `getppid`, which no role allows, would be refused in a confined child.
// The test process's own pid, written before each fork and read only by the forked children.
static PARENT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

fn parent() -> libc::pid_t {
    PARENT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Forks a child that, given `program`, installs it on itself (reporting refusals, not strict),
/// then makes each call and returns what each got. The child makes only async-signal-safe calls
/// (after a fork of a threaded test process) and writes its outcomes down a pipe; its standard
/// error, where it reports refusals, is returned too.
fn run(program: Option<&[libc::sock_filter]>, calls: &[Call]) -> (Vec<libc::c_long>, String) {
    let (out_r, out_w) = pipe();
    let (err_r, err_w) = pipe();
    // SAFETY: `getpid` has no preconditions. Relaxed: the fork orders it for the child.
    PARENT.store(unsafe { libc::getpid() }, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: `fork` in a test; the child below makes only async-signal-safe calls.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // SAFETY: The child's own descriptors; it leaves with `_exit`.
        unsafe {
            libc::dup2(err_w, libc::STDERR_FILENO);
            let code = match program.map(|p| trap::install(false).and_then(|()| install(p))) {
                Some(Err(_)) => 1,
                _ => {
                    for call in calls {
                        let got = call();
                        libc::write(out_w, (&raw const got).cast(), 8);
                    }
                    0
                }
            };
            libc::_exit(code);
        }
    }
    // SAFETY: The parent's copies of the write ends.
    unsafe {
        libc::close(out_w);
        libc::close(err_w);
    }
    let mut out = Vec::new();
    // SAFETY: The read ends are this function's.
    let mut out_r = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(out_r) });
    out_r.read_to_end(&mut out).unwrap();
    let mut err = String::new();
    // SAFETY: As above.
    let mut err_r = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(err_r) });
    err_r.read_to_string(&mut err).unwrap();
    let status = wait(pid);
    assert!(libc::WIFEXITED(status), "probing child died: status {status:#x}, stderr {err}");
    assert_eq!(libc::WEXITSTATUS(status), 0, "installing the filter failed: {err}");
    let got: Vec<_> =
        out.chunks_exact(8).map(|w| libc::c_long::from_ne_bytes(w.try_into().unwrap())).collect();
    assert_eq!(got.len(), calls.len(), "the child stopped before its last probe: {err}");
    (got, err)
}

/// Installs `program` on this thread alone (a forked child has no other).
fn install(program: &[libc::sock_filter]) -> io::Result<()> {
    filter::install(program, false)
}

fn pipe() -> (libc::c_int, libc::c_int) {
    let mut fds = [-1; 2];
    // SAFETY: `fds` is a 2-element array.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    (fds[0], fds[1])
}

fn wait(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    // SAFETY: Waits on our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    status
}

/// The probes every role answers alike.
fn shared_probes() -> Vec<Probe> {
    #[rustfmt::skip]
    let probes: Vec<Probe> = vec![
        Probe { name: "getpid", call: || outcome(unsafe { libc::syscall(libc::SYS_getpid) }),
            open: Some(0), confined: 0 },
        Probe { name: "AF_UNIX socketpair", call: || {
            let mut fds = [-1; 2];
            let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
            unsafe { libc::close(fds[0]); libc::close(fds[1]) };
            outcome(rc.into())
        }, open: Some(0), confined: 0 },
        Probe { name: "PR_SET_NAME",
            call: || outcome(unsafe { libc::prctl(libc::PR_SET_NAME, c"probe".as_ptr()) }.into()),
            open: Some(0), confined: 0 },
        Probe { name: "anonymous mmap", call: || {
            let p = unsafe { libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
            if p == libc::MAP_FAILED { outcome(-1) } else { 0 }
        }, open: Some(0), confined: 0 },
        Probe { name: "sealed memfd", call: || {
            let fd = unsafe { libc::memfd_create(c"probe".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
            if fd < 0 { return outcome(-1) }
            let rc = unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_GROW) };
            unsafe { libc::close(fd) };
            outcome(rc.into())
        }, open: Some(0), confined: 0 },
        Probe { name: "F_GETFD of a closed descriptor",
            call: || outcome(unsafe { libc::fcntl(NOT_OPEN, libc::F_GETFD) }.into()),
            open: Some(EBADF), confined: EBADF },
        Probe { name: "openat /etc/passwd", call: || {
            let fd = unsafe { libc::openat(libc::AT_FDCWD, c"/etc/passwd".as_ptr(), libc::O_RDONLY) };
            if fd >= 0 { unsafe { libc::close(fd) }; }
            outcome(fd.into())
        }, open: Some(0), confined: EPERM },
        Probe { name: "stat of a path", call: || {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            outcome(unsafe { libc::fstatat(libc::AT_FDCWD, c"/etc/passwd".as_ptr(), &mut st, 0) }.into())
        }, open: Some(0), confined: EPERM },
        Probe { name: "statx of a path", call: || {
            let mut stx: libc::statx = unsafe { std::mem::zeroed() };
            outcome(unsafe { libc::statx(libc::AT_FDCWD, c"/etc/passwd".as_ptr(), 0, libc::STATX_BASIC_STATS, &mut stx) }.into())
        }, open: Some(0), confined: EPERM },
        Probe { name: "readlinkat /proc/self/exe", call: || {
            let mut buf = [0u8; 64];
            outcome(unsafe { libc::readlinkat(libc::AT_FDCWD, c"/proc/self/exe".as_ptr(), buf.as_mut_ptr().cast(), 64) } as libc::c_long)
        }, open: Some(0), confined: EPERM },
        Probe { name: "chdir", call: || outcome(unsafe { libc::chdir(c"/".as_ptr()) }.into()),
            open: Some(0), confined: EPERM },
        Probe { name: "AF_INET socket", call: || {
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if fd >= 0 { unsafe { libc::close(fd) }; }
            outcome(fd.into())
        }, open: Some(0), confined: EPERM },
        Probe { name: "AF_UNIX socket", call: || {
            let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if fd >= 0 { unsafe { libc::close(fd) }; }
            outcome(fd.into())
        }, open: Some(0), confined: EPERM },
        Probe { name: "AF_UNIX stream socketpair, flagged", call: || {
            let mut fds = [-1; 2];
            let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
            let rc = unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) };
            unsafe { libc::close(fds[0]); libc::close(fds[1]) };
            outcome(rc.into())
        }, open: Some(0), confined: 0 },
        Probe { name: "AF_UNIX seqpacket socketpair", call: || {
            let mut fds = [-1; 2];
            let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
            let rc = unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) };
            unsafe { libc::close(fds[0]); libc::close(fds[1]) };
            outcome(rc.into())
        }, open: Some(0), confined: 0 },
        // A datagram pair's end sends to whatever socket an address names (`/dev/log`, an
        // abstract name): no pair of it.
        Probe { name: "AF_UNIX datagram socketpair", call: || {
            let mut fds = [-1; 2];
            let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) };
            if rc == 0 { unsafe { libc::close(fds[0]); libc::close(fds[1]) }; }
            outcome(rc.into())
        }, open: Some(0), confined: EPERM },
        Probe { name: "AF_INET socketpair", call: || {
            let mut fds = [-1; 2];
            outcome(unsafe { libc::socketpair(libc::AF_INET, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) }.into())
        }, open: Some(EOPNOTSUPP), confined: EPERM },
        Probe { name: "connect", call: || {
            let addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let len = std::mem::size_of::<libc::sa_family_t>() as libc::socklen_t;
            outcome(unsafe { libc::connect(NOT_OPEN, (&raw const addr).cast(), len) }.into())
        }, open: Some(EBADF), confined: EPERM },
        Probe { name: "bind", call: || {
            let addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let len = std::mem::size_of::<libc::sa_family_t>() as libc::socklen_t;
            outcome(unsafe { libc::bind(NOT_OPEN, (&raw const addr).cast(), len) }.into())
        }, open: Some(EBADF), confined: EPERM },
        Probe { name: "accept4 on another descriptor",
            call: || outcome(unsafe { libc::accept4(NOT_OPEN, std::ptr::null_mut(), std::ptr::null_mut(), 0) }.into()),
            open: Some(EBADF), confined: EPERM },
        Probe { name: "execve", call: || {
            let argv = [c"/nonexistent/probe".as_ptr(), std::ptr::null()];
            let envp = [std::ptr::null()];
            outcome(unsafe { libc::execve(argv[0], argv.as_ptr(), envp.as_ptr()) }.into())
        }, open: Some(ENOENT), confined: EPERM },
        Probe { name: "clone of a process", call: || {
            let rc = unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD as libc::c_long, 0, 0, 0, 0) };
            if rc == 0 { unsafe { libc::_exit(0) } }
            if rc > 0 { let mut st = 0; unsafe { libc::waitpid(rc as libc::pid_t, &mut st, 0) }; }
            outcome(rc)
        }, open: Some(0), confined: EPERM },
        Probe { name: "clone of every flag but the thread's", call: || {
            let flags = !(libc::CLONE_THREAD as libc::c_ulong) & 0xffff_ff00 & !(libc::CLONE_PARENT_SETTID | libc::CLONE_CHILD_SETTID | libc::CLONE_CHILD_CLEARTID | libc::CLONE_SETTLS) as libc::c_ulong;
            outcome(unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) })
        }, open: None, confined: EPERM },
        Probe { name: "clone of a thread in a new network namespace", call: || {
            let flags = (libc::CLONE_THREAD | libc::CLONE_NEWNET) as libc::c_ulong;
            outcome(unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) })
        }, open: Some(EINVAL), confined: EPERM },
        Probe { name: "clone3",
            call: || outcome(unsafe { libc::syscall(libc::SYS_clone3, 0usize, 0usize) }),
            open: Some(EINVAL), confined: ENOSYS },
        Probe { name: "ptrace of the parent", call: || {
            outcome(unsafe { libc::syscall(libc::SYS_ptrace, libc::PTRACE_PEEKDATA, parent(), 0, 0) })
        }, open: Some(ESRCH), confined: EPERM },
        Probe { name: "process_vm_readv of the parent", call: || {
            outcome(unsafe { libc::syscall(libc::SYS_process_vm_readv, parent(), 0, 0, 0, 0, 0) })
        }, open: None, confined: EPERM },
        Probe { name: "pidfd_open of the parent", call: || {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, parent(), 0) };
            if fd >= 0 { unsafe { libc::close(fd as libc::c_int) }; }
            outcome(fd)
        }, open: Some(0), confined: EPERM },
        Probe { name: "kill of a process that is not there",
            call: || outcome(unsafe { libc::kill(0x3fff_fff0, 0) }.into()),
            open: Some(ESRCH), confined: EPERM },
        Probe { name: "tgkill of the parent",
            call: || outcome(unsafe { libc::syscall(libc::SYS_tgkill, parent(), parent(), 0) }),
            open: Some(0), confined: EPERM },
        Probe { name: "F_SETOWN",
            call: || outcome(unsafe { libc::fcntl(NOT_OPEN, libc::F_SETOWN, parent()) }.into()),
            open: Some(EBADF), confined: EPERM },
        Probe { name: "F_SETSIG",
            call: || outcome(unsafe { libc::fcntl(NOT_OPEN, F_SETSIG, libc::SIGKILL) }.into()),
            open: Some(EBADF), confined: EPERM },
        Probe { name: "ioctl TIOCSTI",
            call: || outcome(unsafe { libc::ioctl(NOT_OPEN, libc::TIOCSTI, c"x".as_ptr()) }.into()),
            open: Some(EBADF), confined: EPERM },
        Probe { name: "ioctl TCGETS (isatty)",
            call: || outcome(unsafe { libc::ioctl(NOT_OPEN, libc::TCGETS, std::ptr::null_mut::<u8>()) }.into()),
            open: Some(EBADF), confined: EBADF },
        Probe { name: "ioctl TIOCGWINSZ",
            call: || outcome(unsafe { libc::ioctl(NOT_OPEN, libc::TIOCGWINSZ, std::ptr::null_mut::<u8>()) }.into()),
            open: Some(EBADF), confined: EBADF },
        Probe { name: "ioctl FIONBIO",
            call: || outcome(unsafe { libc::ioctl(NOT_OPEN, libc::FIONBIO, std::ptr::null_mut::<u8>()) }.into()),
            open: Some(EBADF), confined: EBADF },
        Probe { name: "PR_SET_DUMPABLE",
            call: || outcome(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1) }.into()),
            open: Some(0), confined: EPERM },
        Probe { name: "io_uring_setup",
            call: || outcome(unsafe { libc::syscall(libc::SYS_io_uring_setup, 1, std::ptr::null_mut::<u8>()) }),
            open: None, confined: EPERM },
        Probe { name: "a call no rule names", call: || outcome(unsafe { libc::syscall(999) }),
            open: Some(ENOSYS), confined: EPERM },
        // Last: unconfined, it leaves the child in a user namespace of its own.
        Probe { name: "unshare a user namespace",
            call: || outcome(unsafe { libc::unshare(libc::CLONE_NEWUSER) }.into()),
            open: None, confined: EPERM },
    ];
    probes
}

/// Runs `probes`: unconfined, each that says what it gets there must get it (the call reaches
/// the kernel: this is what a process without confinement could do); confined to `role`, each
/// must get its confined outcome, and each refused call must be reported on standard error.
fn check(role: Role, probes: &[Probe]) {
    let open: Vec<&Probe> = probes.iter().filter(|p| p.open.is_some()).collect();
    let calls: Vec<Call> = open.iter().map(|p| p.call).collect();
    let (got, _) = run(None, &calls);
    for (probe, got) in open.iter().zip(got) {
        assert_eq!(Some(got), probe.open, "unconfined {}: got {got}", probe.name);
    }
    // The rules name the confined process's own pid (`tgkill`), which a forked child learns only
    // after the fork: one no process has stands for it, so that the parent's is not its own.
    let program = filter::program(&role.rules(NOT_A_PROCESS)).unwrap();
    let calls: Vec<Call> = probes.iter().map(|p| p.call).collect();
    let (got, err) = run(Some(&program), &calls);
    for (probe, got) in probes.iter().zip(got) {
        assert_eq!(got, probe.confined, "confined {}: got {got}", probe.name);
    }
    assert!(err.contains(&format!("{REFUSAL_MARKER}{} (", libc::SYS_openat)), "{err}");
    assert!(err.contains(&format!("{REFUSAL_MARKER}{} (", libc::SYS_socket)), "{err}");
}

/// The DAX helper's guest host passes; every escape a guest that took it over would want is
/// refused, though an unconfined process gets it.
#[test]
fn the_dax_helper_is_refused_every_escape() {
    let mut probes = shared_probes();
    probes.push(Probe {
        name: "wait4 for a child",
        call: || {
            outcome(
                unsafe {
                    libc::wait4(-1, std::ptr::null_mut(), libc::WNOHANG, std::ptr::null_mut())
                }
                .into(),
            )
        },
        open: Some(ECHILD),
        confined: EPERM,
    });
    probes.push(Probe {
        name: "kill of the parent",
        call: || outcome(unsafe { libc::kill(parent(), 0) }.into()),
        open: Some(0),
        confined: EPERM,
    });
    check(Role::DaxHelper, &probes);
}

/// The gofer accepts on its listener alone, signals and reaps its helper alone (here the probes'
/// parent stands for it), and is refused every other escape.
#[test]
fn the_gofer_is_refused_every_escape_but_its_listener_and_helper() {
    // A pidfd of the probing child's parent, this process, stands for the helper's.
    // SAFETY: `pidfd_open` of this process; the descriptor is this test's until it closes it.
    let helper = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
    assert!(helper >= 0, "pidfd_open: {}", io::Error::last_os_error());
    let helper = helper as libc::c_int;
    HELPER_PIDFD.store(helper, std::sync::atomic::Ordering::Relaxed);
    let mut probes = shared_probes();
    #[rustfmt::skip]
    probes.extend([
        Probe { name: "accept4 on its listener",
            call: || outcome(unsafe { libc::accept4(LISTENER, std::ptr::null_mut(), std::ptr::null_mut(), 0) }.into()),
            open: Some(EBADF), confined: EBADF },
        Probe { name: "wait4 for a child",
            call: || outcome(unsafe { libc::wait4(-1, std::ptr::null_mut(), libc::WNOHANG, std::ptr::null_mut()) }.into()),
            open: Some(ECHILD), confined: ECHILD },
        Probe { name: "a signal to its helper, through its pidfd",
            call: || outcome(unsafe { libc::syscall(libc::SYS_pidfd_send_signal, helper_pidfd(), 0, 0usize, 0) }),
            open: Some(0), confined: 0 },
        // By pid, a signal could reach whatever process has the pid once the helper is gone.
        Probe { name: "kill of its helper by pid",
            call: || outcome(unsafe { libc::kill(parent(), 0) }.into()),
            open: Some(0), confined: EPERM },
        Probe { name: "pidfd_send_signal through another descriptor",
            call: || outcome(unsafe { libc::syscall(libc::SYS_pidfd_send_signal, NOT_OPEN, 0, 0usize, 0) }),
            open: Some(EBADF), confined: EPERM },
    ]);
    check(Role::Gofer { helper, listener: Some(LISTENER) }, &probes);
    // SAFETY: Closes the pidfd this test opened.
    unsafe { libc::close(helper) };
}

/// The pidfd [`the_gofer_is_refused_every_escape_but_its_listener_and_helper`] opened, which its
/// probes use.
// A test's descriptor, written before its forks and read only by its forked children.
static HELPER_PIDFD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn helper_pidfd() -> libc::c_int {
    HELPER_PIDFD.load(std::sync::atomic::Ordering::Relaxed)
}

/// Strict, a refused call kills the process with `SIGSYS`, after saying which call it was.
#[test]
fn strict_a_refused_call_kills_after_reporting_it() {
    // SAFETY: `getpid` has no preconditions.
    let program = filter::program(&Role::DaxHelper.rules(unsafe { libc::getpid() })).unwrap();
    let (err_r, err_w) = pipe();
    // SAFETY: `fork` in a test; the child makes only async-signal-safe calls.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // SAFETY: The child's own; it leaves with `_exit` if it lives.
        unsafe {
            libc::dup2(err_w, libc::STDERR_FILENO);
            if trap::install(true).and_then(|()| install(&program)).is_ok() {
                libc::openat(libc::AT_FDCWD, c"/etc/passwd".as_ptr(), libc::O_RDONLY);
            }
            libc::_exit(0);
        }
    }
    // SAFETY: The parent's copy of the write end.
    unsafe { libc::close(err_w) };
    let mut err = String::new();
    // SAFETY: The read end is this test's.
    std::fs::File::from(unsafe { OwnedFd::from_raw_fd(err_r) }).read_to_string(&mut err).unwrap();
    let status = wait(pid);
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
        "status {status:#x}, stderr {err}"
    );
    // `openat(AT_FDCWD, path)`: the whole line, its first argument the directory's. An `int`, whose
    // register's high word the caller may leave sign-extended or zero: the kernel reads the low.
    let dir = format!("{:x}, 0x", libc::AT_FDCWD as u32);
    let head = format!("{REFUSAL_MARKER}{} (0x", libc::SYS_openat);
    assert!(err.starts_with(&head) && err.contains(&dir), "{err}");
    assert!(err.ends_with(")\n") && err.lines().count() == 1, "{err}");
}

/// Each refused call is reported once, however often it is made, and each failed with `EPERM`.
#[test]
fn a_refused_call_is_reported_once() {
    // SAFETY: `getpid` has no preconditions.
    let program = filter::program(&Role::DaxHelper.rules(unsafe { libc::getpid() })).unwrap();
    let chdir: Call = || outcome(unsafe { libc::chdir(c"/".as_ptr()) }.into());
    let (got, err) = run(Some(&program), &[chdir, chdir, chdir]);
    assert_eq!(got, [EPERM; 3]);
    // `chdir("/")`: its one argument the path's address, the second whatever the register held.
    assert!(err.starts_with(&format!("{REFUSAL_MARKER}{} (0x", libc::SYS_chdir)), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
}

/// The C library's own open of `/proc/sys/vm/overcommit_memory` is refused quietly, unreported
/// and not killing even strict; one path that differs from it by a byte, or stops a byte short,
/// is reported and kills.
#[test]
fn the_c_librarys_expected_open_is_refused_quietly_and_its_near_misses_are_not() {
    // SAFETY: `getpid` has no preconditions.
    let program = filter::program(&Role::DaxHelper.rules(unsafe { libc::getpid() })).unwrap();
    let strict = |path: &'static std::ffi::CStr| -> (libc::c_int, String) {
        let (err_r, err_w) = pipe();
        // SAFETY: `fork` in a test; the child makes only async-signal-safe calls.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: The child's own; it leaves with `_exit` if it lives.
            unsafe {
                libc::dup2(err_w, libc::STDERR_FILENO);
                let mut code = 1;
                if trap::install(true).and_then(|()| install(&program)).is_ok() {
                    let fd = libc::openat(libc::AT_FDCWD, path.as_ptr(), libc::O_RDONLY);
                    code = if fd == -1 && *libc::__errno_location() == libc::EPERM { 0 } else { 2 };
                }
                libc::_exit(code);
            }
        }
        // SAFETY: The parent's copy of the write end.
        unsafe { libc::close(err_w) };
        let mut err = String::new();
        // SAFETY: The read end is this test's.
        std::fs::File::from(unsafe { OwnedFd::from_raw_fd(err_r) })
            .read_to_string(&mut err)
            .unwrap();
        (wait(pid), err)
    };
    for expected in [
        c"/proc/sys/vm/overcommit_memory",
        c"/sys/devices/system/cpu/online",
        c"/proc/stat",
    ] {
        let (status, err) = strict(expected);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "{expected:?}: {status:#x}: {err}"
        );
        assert_eq!(err, "", "{expected:?}");
    }
    for near in [
        c"/proc/sys/vm/overcommit_memorx",
        c"/proc/sys/vm/overcommit_memor",
        c"/sys/devices/system/cpu/onlinx",
        c"/proc/stats",
        c"/etc/passwd",
    ] {
        let (status, err) = strict(near);
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
            "{near:?}: {status:#x}: {err}"
        );
        assert!(err.starts_with(&format!("{REFUSAL_MARKER}{} (", libc::SYS_openat)), "{err}");
    }
}

/// Set, in the process [`confine_holds_threads_already_running`] starts, to the role that test
/// confines it to.
const CHILD_ROLE: &str = "CONFINE_TEST_CHILD";

/// [`confine`] holds every thread of the process, those already running included: a thread
/// started before it is refused `openat` after it, and the process says so. Runs in a process of
/// its own, which it confines.
#[test]
fn confine_holds_threads_already_running() {
    if std::env::var_os(CHILD_ROLE).is_some() {
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            go_rx.recv().unwrap();
            // SAFETY: A plain system call on a constant path.
            let fd =
                unsafe { libc::openat(libc::AT_FDCWD, c"/etc/passwd".as_ptr(), libc::O_RDONLY) };
            done_tx.send(outcome(fd.into())).unwrap();
        });
        confine(Role::DaxHelper).unwrap();
        go_tx.send(()).unwrap();
        let got = done_rx.recv().unwrap();
        thread.join().unwrap();
        println!("thread-openat {got}");
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "role::tests::confine_holds_threads_already_running", "--nocapture"])
        .args(["--test-threads=1"])
        .env(CHILD_ROLE, "dax-helper")
        .env_remove(STRICT_ENV)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains(&format!("thread-openat {EPERM}")), "{stdout}{stderr}");
    assert!(stderr.contains(&format!("{REFUSAL_MARKER}{} (", libc::SYS_openat)), "{stderr}");
}
