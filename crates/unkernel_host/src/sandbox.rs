// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The seccomp allowlist `cladefs-unkernel-dax` runs its guest under (board 17372).
//!
//! The helper's guest is a Linux kernel mounting a tenant's disk image, which another tenant may
//! have crafted: the image is untrusted, and so is everything the guest does with it. The guest is
//! bounded by Wasm64 first; this is the second wall, for a bug in the host's imports that the image
//! reaches. Once its files are open (its VM socket, its initrd, its vsock and DAX-read sockets)
//! and before the guest boots, the helper confines itself, every thread of it
//! (`SECCOMP_FILTER_FLAG_TSYNC`), to the calls the guest's host makes on what it already holds:
//! I/O on open descriptors, `SCM_RIGHTS` arenas on its VM socket, memory, its own threads, clocks
//! and signals. Every other call fails with `EPERM`: opening a path, a socket of any family but
//! `AF_UNIX` pairs, `connect`, `execve`, a process (`clone` without `CLONE_THREAD`), `ptrace`,
//! `mount`, `prctl` beyond naming a thread. `clone3`, whose flags a filter can't read, fails with
//! `ENOSYS`, for the C library to fall back to `clone`. A call of another architecture kills the
//! process.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use libc::{BPF_ABS, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W, sock_filter};
use std::io;

/// The architecture every call must be of (`AUDIT_ARCH_*`).
#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7;

/// What a call's argument must be for its rule to apply: the low word of argument `.0`.
#[derive(Clone, Copy, Debug)]
enum Test {
    /// Equals the value.
    Is(usize, u32),
    /// Has one of the bits set.
    Has(usize, u32),
}

/// A call the filter decides on: what it returns for call `nr` where `test` holds (or always).
#[derive(Clone, Copy, Debug)]
struct Rule {
    nr: libc::c_long,
    test: Option<Test>,
    action: u32,
}

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const REFUSE: u32 = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);
const NOT_HERE: u32 = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & libc::SECCOMP_RET_DATA);

const fn allow(nr: libc::c_long) -> Rule {
    Rule { nr, test: None, action: ALLOW }
}

const fn allow_if(nr: libc::c_long, test: Test) -> Rule {
    Rule { nr, test: Some(test), action: ALLOW }
}

/// The calls the helper makes once confined: the guest's host loop and its DAX faults (Rust's
/// standard library, glibc, `wasm2c`'s runtime, the wire client to the daemon).
fn rules(pid: libc::pid_t) -> Vec<Rule> {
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
        allow(SYS_fcntl),
        allow(SYS_dup3),
        allow(SYS_ppoll),
        allow(SYS_epoll_create1),
        allow(SYS_epoll_ctl),
        allow(SYS_epoll_pwait),
        allow(SYS_eventfd2),
        allow(SYS_pipe2),
        // The VM socket's requests and `SCM_RIGHTS` arenas, the vsock and DAX-read sockets, and
        // the wake pairs the guest's host makes as it boots: `AF_UNIX` pairs only.
        allow(SYS_sendmsg),
        allow(SYS_recvmsg),
        allow(SYS_sendto),
        allow(SYS_recvfrom),
        allow(SYS_shutdown),
        allow(SYS_getsockopt),
        allow(SYS_setsockopt),
        allow_if(SYS_socketpair, Test::Is(0, AF_UNIX as u32)),
        // Memory: the guest's linear memory and DAX window, arenas mapped over it, the heap.
        allow(SYS_mmap),
        allow(SYS_munmap),
        allow(SYS_mremap),
        allow(SYS_mprotect),
        allow(SYS_madvise),
        allow(SYS_brk),
        // The wire client's transfer buffer, made on its first read or write (a sealed memfd).
        allow(SYS_memfd_create),
        allow(SYS_ftruncate),
        // Its own threads and their names, never a process.
        allow_if(SYS_clone, Test::Has(0, CLONE_THREAD as u32)),
        Rule { nr: SYS_clone3, test: None, action: NOT_HERE },
        allow(SYS_futex),
        allow(SYS_set_robust_list),
        allow(SYS_rseq),
        allow(SYS_sched_yield),
        allow(SYS_sched_getaffinity),
        allow(SYS_getpid),
        allow(SYS_gettid),
        allow_if(SYS_prctl, Test::Is(0, PR_SET_NAME as u32)),
        // Signals: its handlers, stacks and masks, and raising one on itself (`abort`).
        allow(SYS_rt_sigaction),
        allow(SYS_rt_sigprocmask),
        allow(SYS_rt_sigreturn),
        // A sleep or wait a signal handler interrupted, which the kernel resumes as this call.
        allow(SYS_restart_syscall),
        allow(SYS_sigaltstack),
        allow_if(SYS_tgkill, Test::Is(0, pid as u32)),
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
    // The calls x86-64 keeps beside their `*at`/`p*` forms, which aarch64 has alone, and
    // `wasm2c`'s segment base for linear memory (`ARCH_SET_GS`, `ARCH_GET_GS`), not `FS`'s.
    #[cfg(target_arch = "x86_64")]
    rules.extend([
        allow(SYS_poll),
        allow(SYS_epoll_wait),
        allow(SYS_dup2),
        allow(SYS_pipe),
        allow_if(SYS_arch_prctl, Test::Is(0, 0x1001)),
        allow_if(SYS_arch_prctl, Test::Is(0, 0x1004)),
    ]);
    rules
}

/// The program [`confine_dax_helper`] installs for the process `pid`.
fn program(pid: libc::pid_t) -> Vec<sock_filter> {
    let stmt = |code: u32, k: u32| sock_filter { code: code as u16, jt: 0, jf: 0, k };
    let jump = |code: u32, k: u32, jf: u8| sock_filter { code: code as u16, jt: 0, jf, k };
    let nr = std::mem::offset_of!(libc::seccomp_data, nr) as u32;
    let args = std::mem::offset_of!(libc::seccomp_data, args) as u32;
    let mut program = vec![
        stmt(BPF_LD | BPF_W | BPF_ABS, std::mem::offset_of!(libc::seccomp_data, arch) as u32),
        sock_filter { code: (BPF_JMP | BPF_JEQ | BPF_K) as u16, jt: 1, jf: 0, k: ARCH },
        stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_KILL_PROCESS),
    ];
    for rule in rules(pid) {
        // Each failing test skips the rest of its rule, its action last, for the next rule: a
        // rule loads the number again after a test loaded an argument.
        let (code, arg, value) = match rule.test {
            None => {
                program.push(stmt(BPF_LD | BPF_W | BPF_ABS, nr));
                program.push(jump(BPF_JMP | BPF_JEQ | BPF_K, rule.nr as u32, 1));
                program.push(stmt(BPF_RET | BPF_K, rule.action));
                continue;
            }
            Some(Test::Is(arg, value)) => (BPF_JMP | BPF_JEQ | BPF_K, arg, value),
            Some(Test::Has(arg, bits)) => (BPF_JMP | BPF_JSET | BPF_K, arg, bits),
        };
        // `arg` < 6: the low word of `args[arg]`, little-endian on both architectures.
        let offset = args.saturating_add(8u32.saturating_mul(arg as u32));
        program.push(stmt(BPF_LD | BPF_W | BPF_ABS, nr));
        program.push(jump(BPF_JMP | BPF_JEQ | BPF_K, rule.nr as u32, 3));
        program.push(stmt(BPF_LD | BPF_W | BPF_ABS, offset));
        program.push(jump(code, value, 1));
        program.push(stmt(BPF_RET | BPF_K, rule.action));
    }
    program.push(stmt(BPF_RET | BPF_K, REFUSE));
    program
}

/// Sets `PR_SET_NO_NEW_PRIVS` and installs `program` on this process: on every thread of it
/// (`SECCOMP_FILTER_FLAG_TSYNC`) when `all_threads`, else on this thread and those it starts.
fn install(program: &[sock_filter], all_threads: bool) -> io::Result<()> {
    let len =
        u16::try_from(program.len()).map_err(|_| io::Error::from_raw_os_error(libc::E2BIG))?;
    let fprog = libc::sock_fprog { len, filter: program.as_ptr().cast_mut() };
    let flags = if all_threads { libc::SECCOMP_FILTER_FLAG_TSYNC } else { 0 };
    // SAFETY: Plain system calls; the kernel copies `fprog`'s program, which outlives the call.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        let rc = libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, flags, &fprog);
        // With TSYNC, a positive result names a thread that could not be synchronized.
        if rc != 0 {
            return Err(if rc > 0 {
                io::Error::other(format!("thread {rc} could not take the seccomp filter"))
            } else {
                io::Error::last_os_error()
            });
        }
    }
    Ok(())
}

/// Confines every thread of this process, for as long as it lives, to the calls
/// `cladefs-unkernel-dax` makes once its files are open (see the module's documentation), and
/// sets `PR_SET_NO_NEW_PRIVS`. A failure is the caller's to fail hard on: the helper never runs
/// a guest unconfined because confining it failed.
pub fn confine_dax_helper() -> io::Result<()> {
    // SAFETY: `getpid` has no preconditions.
    let pid = unsafe { libc::getpid() };
    install(&program(pid), true)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// What a confined process gets from each call it makes: the call's result (`>= 0`) or `-errno`.
    fn outcome(rc: libc::c_long) -> libc::c_long {
        // SAFETY: Reads this thread's errno.
        if rc < 0 { -libc::c_long::from(unsafe { *libc::__errno_location() }) } else { 0 }
    }

    /// Forks a child that installs the helper's filter and makes each call of `probes`, and
    /// returns what each got. The child makes only raw system calls (async-signal-safe after a
    /// fork of a threaded test process) and writes its outcomes down a pipe.
    fn confined(probes: &[fn() -> libc::c_long]) -> Vec<libc::c_long> {
        // Built before the fork: the child must not allocate.
        // SAFETY: `getpid` has no preconditions.
        let program = program(unsafe { libc::getpid() });
        let mut fds = [-1; 2];
        // SAFETY: `fds` is a 2-element array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: `fork` in a test; the child below makes only async-signal-safe calls.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = match install(&program, false) {
                Ok(()) => {
                    for probe in probes {
                        let got = probe();
                        // SAFETY: Writes 8 bytes from a stack value to the pipe's write end.
                        unsafe { libc::write(fds[1], (&raw const got).cast(), 8) };
                    }
                    0
                }
                Err(_) => 1,
            };
            // SAFETY: Leaves the forked child without running the test harness's exit path.
            unsafe { libc::_exit(code) };
        }
        // SAFETY: Closes the parent's copy of the write end.
        unsafe { libc::close(fds[1]) };
        let mut status = 0;
        // SAFETY: Waits on our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "confined child died: status {status:#x}");
        assert_eq!(libc::WEXITSTATUS(status), 0, "installing the filter failed");
        let mut got = Vec::new();
        let mut word = [0u8; 8];
        // SAFETY: Reads 8 bytes at a time into a stack buffer until EOF.
        while unsafe { libc::read(fds[0], word.as_mut_ptr().cast(), 8) } == 8 {
            got.push(libc::c_long::from_ne_bytes(word));
        }
        // SAFETY: Closes the read end.
        unsafe { libc::close(fds[0]) };
        assert_eq!(got.len(), probes.len(), "the child stopped before its last probe");
        got
    }

    /// The calls the guest's host needs pass; each a compromised guest would want is refused with
    /// `EPERM` (`clone3` with `ENOSYS`), each of which an unconfined process would be given: the
    /// edges of each argument test (a socket pair of another family, `clone` with every flag but
    /// the thread's, `prctl` beside `PR_SET_NAME`, a signal to another process) and a call no
    /// rule names. A refused `execve` or `clone` that went through shows as probes missing or
    /// doubled.
    #[test]
    fn helper_filter_refuses_escapes_and_allows_the_guests_host() {
        let eperm = -libc::c_long::from(libc::EPERM);
        let enosys = -libc::c_long::from(libc::ENOSYS);
        let probes: Vec<(&str, fn() -> libc::c_long, libc::c_long)> = vec![
            ("getpid", || outcome(unsafe { libc::syscall(libc::SYS_getpid) }), 0),
            (
                "AF_UNIX socketpair",
                || {
                    let mut fds = [-1; 2];
                    let rc = unsafe {
                        libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr())
                    };
                    outcome(rc.into())
                },
                0,
            ),
            (
                "PR_SET_NAME",
                || outcome(unsafe { libc::prctl(libc::PR_SET_NAME, c"probe".as_ptr()) }.into()),
                0,
            ),
            (
                "anonymous mmap",
                || {
                    let p = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            4096,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                            -1,
                            0,
                        )
                    };
                    if p == libc::MAP_FAILED { outcome(-1) } else { 0 }
                },
                0,
            ),
            (
                "openat /etc/passwd",
                || {
                    outcome(
                        unsafe {
                            libc::openat(libc::AT_FDCWD, c"/etc/passwd".as_ptr(), libc::O_RDONLY)
                        }
                        .into(),
                    )
                },
                eperm,
            ),
            (
                "AF_INET socket",
                || outcome(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) }.into()),
                eperm,
            ),
            (
                "AF_UNIX socket",
                || outcome(unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) }.into()),
                eperm,
            ),
            (
                "AF_INET socketpair",
                || {
                    let mut fds = [-1; 2];
                    let rc = unsafe {
                        libc::socketpair(libc::AF_INET, libc::SOCK_STREAM, 0, fds.as_mut_ptr())
                    };
                    outcome(rc.into())
                },
                eperm,
            ),
            (
                "execve",
                || {
                    let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
                    let envp = [std::ptr::null()];
                    outcome(unsafe { libc::execve(argv[0], argv.as_ptr(), envp.as_ptr()) }.into())
                },
                eperm,
            ),
            (
                "clone of a process",
                || {
                    outcome(unsafe {
                        libc::syscall(libc::SYS_clone, libc::SIGCHLD as libc::c_long, 0, 0, 0, 0)
                    })
                },
                eperm,
            ),
            (
                "clone of every flag but the thread's",
                || {
                    let flags = !(libc::CLONE_THREAD as libc::c_ulong) & 0xffff_ff00;
                    outcome(unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) })
                },
                eperm,
            ),
            (
                "clone3",
                || outcome(unsafe { libc::syscall(libc::SYS_clone3, 0usize, 0usize) }),
                enosys,
            ),
            (
                "ptrace",
                || {
                    outcome(unsafe {
                        libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0, 0, 0)
                    })
                },
                eperm,
            ),
            (
                "PR_SET_DUMPABLE",
                || outcome(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1) }.into()),
                eperm,
            ),
            (
                "tgkill of pid 1",
                || outcome(unsafe { libc::syscall(libc::SYS_tgkill, 1, 1, 0) }),
                eperm,
            ),
            ("chdir", || outcome(unsafe { libc::chdir(c"/".as_ptr()) }.into()), eperm),
            (
                "kill of the parent",
                || outcome(unsafe { libc::kill(libc::getppid(), 0) }.into()),
                eperm,
            ),
            ("an unassigned call", || outcome(unsafe { libc::syscall(999) }), eperm),
        ];
        let calls: Vec<fn() -> libc::c_long> = probes.iter().map(|(_, f, _)| *f).collect();
        let got = confined(&calls);
        for ((name, _, want), got) in probes.iter().zip(got) {
            assert_eq!(got, *want, "{name}: got {got}, want {want}");
        }
    }

    /// Every rule's jumps land inside the program, and its argument loads inside `seccomp_data`:
    /// a rule added with a wrong skip would jump into another's action.
    #[test]
    fn helper_filter_jumps_stay_inside_its_program() {
        let program = program(1);
        let data = std::mem::size_of::<libc::seccomp_data>() as u32;
        for (at, insn) in program.iter().enumerate() {
            let class = u32::from(insn.code) & 0x07;
            if class == BPF_JMP {
                for skip in [insn.jt, insn.jf] {
                    assert!(at + 1 + usize::from(skip) < program.len(), "insn {at} jumps out");
                }
            }
            if u32::from(insn.code) == BPF_LD | BPF_W | BPF_ABS {
                assert!(insn.k + 4 <= data, "insn {at} loads past seccomp_data");
            }
        }
        assert_eq!(program.last().map(|i| i.k), Some(REFUSE));
    }
}
