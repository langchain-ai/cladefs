// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A child given only what its parent hands it ([`Spawn`]).

use std::ffi::OsStr;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd as _, BorrowedFd, RawFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Output, Stdio};

/// The only variables of this process's environment a child is given, unless its spawner adds
/// others: where it finds the programs it runs, diagnostics and [`crate::STRICT_ENV`], never a
/// credential (the daemon's `AWS_SECRET_ACCESS_KEY`, `CLADEFSD_BUCKET_*`, KMS settings).
pub const CHILD_ENV: &[&str] = &[
    "PATH",
    "RUST_BACKTRACE",
    "RUST_LIB_BACKTRACE",
    "ASAN_OPTIONS",
    "LSAN_OPTIONS",
    "MSAN_OPTIONS",
    "TSAN_OPTIONS",
    "UBSAN_OPTIONS",
    crate::STRICT_ENV,
];

/// A command whose child is given only what this process hands it: an environment of
/// [`CHILD_ENV`] and what [`Spawn::command`] adds, standard input from `/dev/null` unless set,
/// its standard streams and the descriptors [`Spawn::pass`] names (every other closes on `exec`,
/// whoever opened it and however), and no new privileges (`PR_SET_NO_NEW_PRIVS`). On Linux it is
/// killed (`PR_SET_PDEATHSIG`) when its parent dies: the process ([`Spawn::spawn`]), or the
/// thread that waits for it ([`Spawn::spawn_waited_here`], [`Spawn::output`]).
pub struct Spawn<'fd> {
    command: Command,
    passed: Vec<RawFd>,
    _fds: PhantomData<BorrowedFd<'fd>>,
}

impl<'fd> Spawn<'fd> {
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        let mut command = Command::new(program);
        command.env_clear().stdin(Stdio::null());
        for name in CHILD_ENV {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        Self { command, passed: Vec::new(), _fds: PhantomData }
    }

    /// The command: its arguments, the variables it adds, its standard streams.
    pub fn command(&mut self) -> &mut Command {
        &mut self.command
    }

    /// Hands `fd` to the child under its number, which it returns for the child's arguments. One
    /// of the standard streams' numbers is refused when spawning (`EBADF`).
    pub fn pass(&mut self, fd: BorrowedFd<'fd>) -> RawFd {
        let raw = fd.as_raw_fd();
        self.passed.push(raw);
        raw
    }

    /// Spawns the child, killed when this process dies, though not when the calling thread
    /// exits (a Tokio blocking thread exits once idle): it is forked from a thread that lives as
    /// long as the process.
    pub fn spawn(self) -> io::Result<Child> {
        let command = self.prepare()?;
        #[cfg(target_os = "linux")]
        return spawn_tied_to_process(command);
        #[cfg(not(target_os = "linux"))]
        {
            let mut command = command;
            command.spawn()
        }
    }

    /// Spawns the child from the calling thread, which must wait for it: it is killed when that
    /// thread exits. It is in that thread's namespaces (a private mount namespace of its own).
    pub fn spawn_waited_here(self) -> io::Result<Child> {
        self.prepare()?.spawn()
    }

    /// Runs the child from the calling thread (as [`Self::spawn_waited_here`]) and waits for it,
    /// as [`Command::status`] does.
    pub fn status(self) -> io::Result<ExitStatus> {
        self.prepare()?.status()
    }

    /// Runs the child from the calling thread (as [`Self::spawn_waited_here`]) and waits for it,
    /// as [`Command::output`] does: what it writes to a standard stream the command left unset is
    /// kept, and one it set (`Stdio::null()`) is left as set.
    pub fn output(self) -> io::Result<Output> {
        self.prepare()?.output()
    }

    fn prepare(self) -> io::Result<Command> {
        let Self { mut command, passed, _fds } = self;
        if passed.iter().any(|&fd| fd < 3) {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // SAFETY: `getpid` has no preconditions.
        let parent = unsafe { libc::getpid() };
        // SAFETY: `enter` makes only async-signal-safe calls, on values captured before the fork
        // (std runs it after the child's standard streams are set, before `exec`).
        unsafe { command.pre_exec(move || enter(parent, &passed)) };
        Ok(command)
    }
}

/// In a forked child, before `exec`: dies with `parent`, closes on `exec` every descriptor but its
/// standard streams and `passed`, and gains no privileges. Async-signal-safe.
fn enter(parent: libc::pid_t, passed: &[RawFd]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        die_with(parent)?;
        cloexec_from(3)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = parent;
    for &fd in passed {
        // SAFETY: A plain system call on an integer.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    no_new_privs()
}

/// Has the kernel kill this forked child when the thread that forked it exits, and fails if its
/// parent `parent` already has. Async-signal-safe.
///
/// `PR_SET_PDEATHSIG` fires on the forking *thread*'s exit, not its process's: a child that must
/// outlive the thread is forked from one that lives as long as the process
/// ([`spawn_tied_to_process`]).
#[cfg(target_os = "linux")]
fn die_with(parent: libc::pid_t) -> io::Result<()> {
    // SAFETY: Plain system calls on integers.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        // The parent died before the signal was armed: the child was reparented already.
        if libc::getppid() != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Ok(())
}

/// Marks every descriptor from `lowest` on to close on `exec` (`CLOSE_RANGE_CLOEXEC`), leaving
/// open, until the `exec`, what the forked child still uses (std's pipe of `exec` errors).
/// Async-signal-safe; fails on kernels before 5.11.
#[cfg(target_os = "linux")]
pub fn cloexec_from(lowest: libc::c_uint) -> io::Result<()> {
    /// `CLOSE_RANGE_CLOEXEC` (`include/uapi/linux/close_range.h`).
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    // SAFETY: A plain system call on integers.
    let rc = unsafe {
        libc::syscall(libc::SYS_close_range, lowest, libc::c_uint::MAX, CLOSE_RANGE_CLOEXEC)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets `PR_SET_NO_NEW_PRIVS`: no `exec` of this process or its children gains a privilege
/// (set-user-ID, file capabilities). Async-signal-safe.
pub fn no_new_privs() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    // SAFETY: A plain system call on integers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Spawns `command` from the process's spawner thread, which lives as long as the process, so
/// that a child's `PR_SET_PDEATHSIG` fires when this process dies and never when a caller's
/// thread does.
#[cfg(target_os = "linux")]
fn spawn_tied_to_process(command: Command) -> io::Result<Child> {
    use std::sync::{Mutex, mpsc};
    type Request = (Command, mpsc::Sender<io::Result<Child>>);
    // The process's one spawner thread: a fact of the process, outside the simulation (no
    // confined child runs under madsim), shared by every caller of every host.
    static SPAWNER: Mutex<Option<mpsc::Sender<Request>>> = Mutex::new(None);
    let spawner = {
        let mut spawner = SPAWNER.lock().unwrap_or_else(|e| e.into_inner());
        match &*spawner {
            Some(tx) => tx.clone(),
            None => {
                let (tx, rx) = mpsc::channel::<Request>();
                std::thread::Builder::new().name("cladefs-spawner".into()).spawn(move || {
                    while let Ok((mut command, reply)) = rx.recv() {
                        // A caller that went away leaves no child behind.
                        if let Err(mpsc::SendError(Ok(mut child))) = reply.send(command.spawn()) {
                            // Best effort: the child is ours to kill and reap, and nobody waits.
                            let _ = child.kill();
                            // Reaping a child just killed; nobody waits for its status.
                            let _ = child.wait();
                        }
                    }
                })?;
                *spawner = Some(tx.clone());
                tx
            }
        }
    };
    let (reply, spawned) = mpsc::channel();
    spawner.send((command, reply)).map_err(|_| io::Error::other("the spawner thread is gone"))?;
    spawned.recv().map_err(|_| io::Error::other("the spawner thread is gone"))?
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
