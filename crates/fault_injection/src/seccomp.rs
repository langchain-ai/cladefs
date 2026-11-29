// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: seccomp filters for tests (board 15000): programs that act on the system calls they
//! name, each where its arguments' low words are as said, and let every other call go; filters of
//! a whole process, which refuse a call for as long as it lives ([`refuse_system_call`]); and
//! filters of a thread and those it starts, which ask a [`Listener`] about each call they name,
//! for a supervisor to let it go on or fail it as it likes.

use libc::{BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, sock_filter};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// The architecture the programs check calls are of: this one's, which a call of another (an x86
/// process's 32-bit calls) isn't, and goes.
#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7;

/// A system call a program acts on: its number, where its arguments are as `args` say, each the
/// index of one and its low word, which comes first, little-endian.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub nr: libc::c_long,
    pub args: Vec<(usize, u32)>,
}

impl Call {
    /// The call `nr`, whatever its arguments.
    pub fn any(nr: libc::c_long) -> Self {
        Self { nr, args: Vec::new() }
    }

    /// The call `nr`, where its argument `arg`'s low word is `value`.
    pub fn with(nr: libc::c_long, arg: usize, value: u32) -> Self {
        Self { nr, args: vec![(arg, value)] }
    }
}

/// A program that returns `action` for each call of `calls`, and lets every other call go.
pub fn program(calls: &[Call], action: u32) -> Vec<sock_filter> {
    let load = |offset: usize| sock_filter {
        code: (BPF_LD | BPF_W | BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: offset as u32,
    };
    let ret = |k: u32| sock_filter { code: (BPF_RET | BPF_K) as u16, jt: 0, jf: 0, k };
    let jump_unless = |value: u32, skip: usize| sock_filter {
        code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
        jt: 0,
        jf: u8::try_from(skip).expect("a short block"),
        k: value,
    };
    let (nr, args) = (
        std::mem::offset_of!(libc::seccomp_data, nr),
        std::mem::offset_of!(libc::seccomp_data, args),
    );
    // Another architecture's call goes: past it, the call's own blocks.
    let mut program = vec![
        load(std::mem::offset_of!(libc::seccomp_data, arch)),
        sock_filter { code: (BPF_JMP | BPF_JEQ | BPF_K) as u16, jt: 1, jf: 0, k: ARCH },
        ret(libc::SECCOMP_RET_ALLOW),
    ];
    for call in calls {
        // Each test that fails jumps past the block's last instruction, its action, to the next.
        let tests = 1 + call.args.len();
        let mut left = 2 * tests;
        program.push(load(nr));
        left -= 1;
        program.push(jump_unless(call.nr as u32, left));
        left -= 1;
        for (arg, value) in &call.args {
            program.push(load(args + 8 * arg));
            left -= 1;
            program.push(jump_unless(*value, left));
            left -= 1;
        }
        program.push(ret(action));
    }
    program.push(ret(libc::SECCOMP_RET_ALLOW));
    program
}

/// Filters every thread of this process, those it makes and the processes it starts with
/// `program`, for as long as it lives, which nextest gives each test of its own.
pub fn filter_process(program: &[sock_filter]) {
    let filter = libc::sock_fprog {
        len: u16::try_from(program.len()).expect("a seccomp program of 64 Ki instructions"),
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: Plain system calls: the filter, which they copy, outlives them.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        let set = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &filter,
        );
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    }
}

/// Has this process's threads, those it makes and the processes it starts find the system call
/// `call` failing with `errno` where its arguments are as `args` say, each the index of one and
/// the low word it is: as a kernel without what the call asks for, or a daemon without the right
/// to it, answers, for tests of the daemon on such hosts. For as long as the process lives.
pub fn refuse_system_call(call: libc::c_long, args: &[(usize, u32)], errno: u16) {
    let call = Call { nr: call, args: args.to_vec() };
    filter_process(&program(&[call], libc::SECCOMP_RET_ERRNO | u32::from(errno)));
}

/// Filters this thread, and those it starts from now on, and the processes they start, with
/// `program`, whose calls it notifies the listener returned of (`SECCOMP_RET_USER_NOTIF`): a
/// thread of the process started before is not filtered, the listener's supervisor among them,
/// which must be, as a call of its own it is asked about would wait on itself.
pub fn filter_thread_notifying(program: &[sock_filter]) -> std::io::Result<Listener> {
    let len = u16::try_from(program.len()).expect("a seccomp program of 64 Ki instructions");
    let program = libc::sock_fprog { len, filter: program.as_ptr().cast_mut() };
    // SAFETY: Plain system calls: this thread can gain no privileges from now on, as a filter of
    // an unprivileged thread must, and is filtered by `program`, which the kernel copies.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let flags = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER;
        let listener =
            libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, flags, &program);
        if listener < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Listener(OwnedFd::from_raw_fd(listener as libc::c_int)))
    }
}

/// A call a filter asked about.
#[derive(Clone, Copy, Debug)]
pub struct Notification {
    /// What answers it ([`Listener::answer`]).
    pub id: u64,
    /// The thread that made it, as this process's namespace numbers it.
    pub tid: libc::pid_t,
    pub nr: libc::c_long,
    pub args: [u64; 6],
}

/// What a call asked about gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It goes on, as if no filter had asked.
    Continue,
    /// It fails with this errno, unmade.
    Fail(i32),
}

/// What a [`Listener`]'s wait ended with.
#[derive(Clone, Copy, Debug)]
pub enum Received {
    /// A call asked about.
    Call(Notification),
    /// The descriptor it waited on beside the listener became readable.
    Woken,
    /// Every thread and process the filter filters is gone.
    Gone,
}

/// The listener of a filter that asks about calls ([`filter_thread_notifying`]).
#[derive(Debug)]
pub struct Listener(OwnedFd);

impl Listener {
    /// The next call asked about, waiting for one; none once every thread and process the filter
    /// filters is gone.
    pub fn receive(&self) -> std::io::Result<Option<Notification>> {
        match self.wait(None)? {
            Received::Call(notification) => Ok(Some(notification)),
            Received::Gone => Ok(None),
            Received::Woken => unreachable!("woken by no descriptor"),
        }
    }

    /// The next call asked about, waiting for one, or for `woken` to be readable, which this
    /// leaves as it is.
    pub fn receive_or_woken(&self, woken: BorrowedFd<'_>) -> std::io::Result<Received> {
        self.wait(Some(woken))
    }

    fn wait(&self, woken: Option<BorrowedFd<'_>>) -> std::io::Result<Received> {
        let fd = self.0.as_raw_fd();
        let woken = woken.map_or(-1, |woken| woken.as_raw_fd());
        loop {
            // A negative descriptor's entry is passed over.
            let mut polled = [
                libc::pollfd { fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: woken, events: libc::POLLIN, revents: 0 },
            ];
            // SAFETY: Plain system call on two `pollfd`s.
            if unsafe { libc::poll(polled.as_mut_ptr(), 2, -1) } < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if polled[1].revents & libc::POLLIN != 0 {
                return Ok(Received::Woken);
            }
            // Hung up alone: those it filters are gone.
            if polled[0].revents & libc::POLLIN == 0 {
                return Ok(Received::Gone);
            }
            // SAFETY: Zeros are a notification, which the kernel overwrites.
            let mut notification: libc::seccomp_notif = unsafe { std::mem::zeroed() };
            // SAFETY: Receives a notification into `notification`, its size.
            if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut notification) } < 0 {
                let error = std::io::Error::last_os_error();
                // The call interrupted before it was received: signalled, it goes on without it.
                if error.raw_os_error() == Some(libc::ENOENT) {
                    continue;
                }
                return Err(error);
            }
            return Ok(Received::Call(Notification {
                id: notification.id,
                tid: notification.pid as libc::pid_t,
                nr: notification.data.nr.into(),
                args: notification.data.args,
            }));
        }
    }

    /// Answers the call `id` asked about with `answer`. A call interrupted since, signalled, goes
    /// on without it: no error.
    pub fn answer(&self, id: u64, answer: Answer) -> std::io::Result<()> {
        let (error, flags) = match answer {
            Answer::Continue => (0, libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32),
            Answer::Fail(errno) => (-errno, 0),
        };
        let mut response = libc::seccomp_notif_resp { id, val: 0, error, flags };
        // SAFETY: Sends the response, its size.
        if unsafe { libc::ioctl(self.0.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_SEND, &mut response) }
            < 0
        {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(error);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program's blocks each fall through to the next where a test fails, and a call of none goes:
    /// a pure function's edges, which a filter installed can't show (it would refuse the test's own
    /// calls).
    #[test]
    fn programs_jump_to_the_next_call_where_a_test_fails() {
        let calls =
            [Call::any(7), Call::with(9, 1, 3), Call { nr: 11, args: vec![(0, 1), (2, 5)] }];
        let program = program(&calls, libc::SECCOMP_RET_ERRNO | 5);
        // Interprets the program on a call of `nr` with `args`.
        let run = |nr: u32, args: [u64; 6]| {
            let mut pc = 0;
            let mut accumulator = 0u32;
            loop {
                let insn = program[pc];
                match insn.code as u32 {
                    code if code == BPF_LD | BPF_W | BPF_ABS => {
                        let k = insn.k as usize;
                        accumulator = if k == std::mem::offset_of!(libc::seccomp_data, arch) {
                            ARCH
                        } else if k == std::mem::offset_of!(libc::seccomp_data, nr) {
                            nr
                        } else {
                            let base = std::mem::offset_of!(libc::seccomp_data, args);
                            args[(k - base) / 8] as u32
                        };
                        pc += 1;
                    }
                    code if code == BPF_JMP | BPF_JEQ | BPF_K => {
                        let skip = if accumulator == insn.k { insn.jt } else { insn.jf };
                        pc += 1 + skip as usize;
                    }
                    code if code == BPF_RET | BPF_K => return insn.k,
                    code => panic!("instruction {code:#x}"),
                }
            }
        };
        let (allow, refuse) = (libc::SECCOMP_RET_ALLOW, libc::SECCOMP_RET_ERRNO | 5);
        assert_eq!(run(7, [0; 6]), refuse);
        assert_eq!(run(9, [0, 3, 0, 0, 0, 0]), refuse);
        assert_eq!(run(9, [0, 4, 0, 0, 0, 0]), allow);
        assert_eq!(run(11, [1, 0, 5, 0, 0, 0]), refuse);
        assert_eq!(run(11, [1, 0, 6, 0, 0, 0]), allow);
        assert_eq!(run(11, [2, 0, 5, 0, 0, 0]), allow);
        assert_eq!(run(8, [0; 6]), allow);
        // A low word alone is tested.
        assert_eq!(run(9, [0, 3 | (1 << 32), 0, 0, 0, 0]), refuse);
    }
}
