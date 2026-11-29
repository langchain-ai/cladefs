// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: system calls failing as a host's do for a while (board 15000): an [`Injector`]
//! filters the calls of a test's thread, and of every thread and process it starts after,
//! asking its supervisor about each call its [`Rule`]s may name; while a [`FaultWindow`] lasts, the
//! supervisor fails those its rule names, as often as the rule says, with one of the rule's
//! errors, and lets every other call go on; or, a stalling rule's, holds them unanswered until the
//! window ends, as a disk that stops answering for a while holds them. A fault window dropped, every call
//! goes on again: what a test checks is that cladefs gets over it.
//!
//! The supervisor runs on a thread started before the filter, which it doesn't filter: it reads
//! a thread's name and a descriptor's path itself, as a call it were asked about would wait on
//! it. It takes no lock a thread waiting on it may hold: it prints nothing (a thread of the
//! daemon's whose `write` it is asked about may hold standard error's lock), and allocates nothing
//! (one asked about in the allocator, its heap trimmed, may hold the allocator's): its counts are
//! made as a fault window is, its buffers on its stack.
//!
//! A thread the test starts before installing its injector isn't filtered; nor is the daemon's
//! runtime, if it was built before. [`Injector::unfiltered`] names the threads of the process
//! that escaped, for a test to check that what it means to fault is filtered.

use crate::Rng;
use crate::seccomp::{self, Answer, Call, Listener, Notification, Received};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// A host out of descriptors: the errors a call that makes one fails with, for a while, as the
/// process or the host has as many open as it may (`EMFILE`, `ENFILE`), or the kernel no memory
/// for one (`ENOBUFS`, `ENOMEM`), as each call's manual page says it may.
pub fn descriptor_calls() -> Vec<(Call, &'static [i32])> {
    use libc::{EMFILE, ENFILE, ENOBUFS, ENOMEM};
    const NETWORK: &[i32] = &[EMFILE, ENFILE, ENOBUFS, ENOMEM];
    const FILE: &[i32] = &[EMFILE, ENFILE, ENOMEM];
    const DUP: &[i32] = &[EMFILE];
    let mut calls = vec![
        (Call::any(libc::SYS_accept), NETWORK),
        (Call::any(libc::SYS_accept4), NETWORK),
        (Call::any(libc::SYS_socket), NETWORK),
        (Call::any(libc::SYS_socketpair), NETWORK),
        (Call::any(libc::SYS_openat), FILE),
        (Call::any(libc::SYS_openat2), FILE),
        (Call::any(libc::SYS_pipe2), FILE),
        (Call::any(libc::SYS_eventfd2), FILE),
        (Call::any(libc::SYS_epoll_create1), FILE),
        (Call::any(libc::SYS_timerfd_create), FILE),
        (Call::any(libc::SYS_signalfd4), FILE),
        (Call::any(libc::SYS_inotify_init1), FILE),
        (Call::any(libc::SYS_memfd_create), FILE),
        (Call::any(libc::SYS_pidfd_open), FILE),
        (Call::any(libc::SYS_userfaultfd), FILE),
        (Call::any(libc::SYS_dup), DUP),
        (Call::any(libc::SYS_dup3), DUP),
        (Call::with(libc::SYS_fcntl, 1, libc::F_DUPFD as u32), DUP),
        (Call::with(libc::SYS_fcntl, 1, libc::F_DUPFD_CLOEXEC as u32), DUP),
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([
        (Call::any(libc::SYS_open), FILE),
        (Call::any(libc::SYS_creat), FILE),
        (Call::any(libc::SYS_pipe), FILE),
        (Call::any(libc::SYS_eventfd), FILE),
        (Call::any(libc::SYS_epoll_create), FILE),
        (Call::any(libc::SYS_signalfd), FILE),
        (Call::any(libc::SYS_inotify_init), FILE),
        (Call::any(libc::SYS_dup2), DUP),
    ]);
    calls
}

/// The calls that write a file's bytes or give it room: those a disk full fails (`ENOSPC`), or
/// one failing (`EIO`). Their first argument is the file's descriptor ([`Rule::under`]).
pub fn write_calls() -> Vec<Call> {
    [
        libc::SYS_write,
        libc::SYS_pwrite64,
        libc::SYS_writev,
        libc::SYS_pwritev,
        libc::SYS_pwritev2,
        libc::SYS_fallocate,
    ]
    .into_iter()
    .map(Call::any)
    .collect()
}

/// The calls that make a file's writes durable: those a disk failing fails (`EIO`), and a disk
/// full too where writes take their room late, as a thin volume or a network file system does
/// (`ENOSPC`).
pub fn sync_calls() -> Vec<Call> {
    [libc::SYS_fsync, libc::SYS_fdatasync, libc::SYS_sync_file_range]
        .into_iter()
        .map(Call::any)
        .collect()
}

/// Which threads a rule fails the calls of, by the name each has (`/proc/<tid>/comm`, 15 bytes at
/// most): each name a prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Threads {
    All,
    /// Those whose name begins with one of these.
    Named(Vec<String>),
    /// Those whose name begins with none of these: a VM process's client threads, of the test,
    /// left alone where the daemon's fail.
    Except(Vec<String>),
}

impl Threads {
    fn take(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Named(prefixes) => {
                prefixes.iter().any(|prefix| name.starts_with(prefix.as_str()))
            }
            Self::Except(prefixes) => {
                !prefixes.iter().any(|prefix| name.starts_with(prefix.as_str()))
            }
        }
    }
}

/// What a [`FaultWindow`] fails: the calls it names, each with one of its errors drawn each time, as
/// often as `odds` says, made by the threads `threads` takes; and, if `under` names a directory,
/// only where the call's first argument is a descriptor of a file below it. Or, if it `stalls`,
/// holds those calls unanswered until the fault window ends, then lets them go on.
#[derive(Clone, Debug)]
pub struct Rule {
    pub calls: Vec<(Call, Vec<i32>)>,
    pub stalls: bool,
    /// The chance each call it names fails, out of 1.
    pub odds: f64,
    pub threads: Threads,
    pub under: Option<PathBuf>,
}

impl Rule {
    /// Each call of `calls` failing with one of its errors, every time, whoever makes it.
    pub fn new(calls: impl IntoIterator<Item = (Call, Vec<i32>)>) -> Self {
        let calls = calls.into_iter().collect();
        Self { calls, stalls: false, odds: 1.0, threads: Threads::All, under: None }
    }

    /// Each call of `calls` held unanswered while its fault window lasts, every time, whoever makes it:
    /// as a disk, or a file system, that stops answering for a while.
    pub fn stall(calls: impl IntoIterator<Item = Call>) -> Self {
        Self { stalls: true, ..Self::new(calls.into_iter().map(|call| (call, Vec::new()))) }
    }

    /// A disk that stops answering for a while: its writes and syncs held ([`write_calls`],
    /// [`sync_calls`]).
    pub fn stalled_disk() -> Self {
        Self::stall(write_calls().into_iter().chain(sync_calls()))
    }

    /// A host out of descriptors ([`descriptor_calls`]).
    pub fn descriptors() -> Self {
        Self::new(descriptor_calls().into_iter().map(|(call, errors)| (call, errors.to_vec())))
    }

    /// A disk full ([`write_calls`], `ENOSPC`), its syncs answering.
    pub fn no_space() -> Self {
        Self::new(write_calls().into_iter().map(|call| (call, vec![libc::ENOSPC])))
    }

    /// A disk failing: its writes and syncs fail `EIO`.
    pub fn failing_disk() -> Self {
        let calls = write_calls().into_iter().chain(sync_calls());
        Self::new(calls.map(|call| (call, vec![libc::EIO])))
    }

    /// As often as `odds`, out of 1.
    pub fn odds(self, odds: f64) -> Self {
        Self { odds, ..self }
    }

    /// Of the threads `threads` takes.
    pub fn threads(self, threads: Threads) -> Self {
        Self { threads, ..self }
    }

    /// Only where a call's first argument is a descriptor of a file below `dir`: a disk's files.
    /// `dir` as the kernel names the files below it, its symbolic links resolved.
    pub fn under(self, dir: &Path) -> Self {
        let dir = dir.canonicalize().unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        Self { under: Some(dir), ..self }
    }

    /// Only those of its calls `keep` keeps: a random part of them, as a test draws it.
    pub fn only(self, keep: impl FnMut(&(Call, Vec<i32>)) -> bool) -> Self {
        let mut calls = self.calls;
        calls.retain(keep);
        Self { calls, ..self }
    }

    /// The errors it fails `notification`'s call with, if it names it: its call's.
    fn errors_of(&self, notification: &Notification) -> Option<&[i32]> {
        let named = |call: &Call| {
            call.nr == notification.nr
                && call.args.iter().all(|&(arg, value)| notification.args[arg] as u32 == value)
        };
        self.calls.iter().find(|(call, _)| named(call)).map(|(_, errors)| errors.as_slice())
    }
}

/// What a fault window failed: how many calls, by call number and errno; those it held, of a stalling
/// rule, under errno 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Failed(pub BTreeMap<(libc::c_long, i32), u64>);

impl Failed {
    pub fn total(&self) -> u64 {
        self.0.values().sum()
    }

    /// How many calls `nr` it failed, whatever their errno.
    pub fn of(&self, nr: libc::c_long) -> u64 {
        self.0.iter().filter(|((call, _), _)| *call == nr).map(|(_, count)| count).sum()
    }
}

/// A rule in force, and what it failed.
struct Active {
    id: u64,
    rule: Rule,
    failed: Arc<Mutex<Failed>>,
}

/// What the supervisor and the test share.
struct Shared {
    /// The rules in force, oldest first: a call the first that fails it fails.
    active: Mutex<Vec<Active>>,
    /// The threads whose calls never fail: the test's, which plays a host's VM processes.
    exempt: Mutex<BTreeSet<libc::pid_t>>,
    /// How many calls it was asked about, by number.
    asked: Mutex<BTreeMap<libc::c_long, u64>>,
    rng: Mutex<Rng>,
    next: std::sync::atomic::AtomicU64,
    /// Written as a fault window ends, which wakes the supervisor to let the calls it held go on.
    ended: OwnedFd,
}

impl Shared {
    /// Wakes the supervisor: a fault window ended. Its write to `ended` is exempt by construction
    /// in [`decide`], so any thread may drop a fault window under any active rule.
    fn wake(&self) {
        let one = 1u64.to_ne_bytes();
        // SAFETY: Writes eight bytes to the eventfd this owns, as an eventfd's write is.
        let wrote = unsafe { libc::write(self.ended.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        assert_eq!(wrote, 8, "waking the fault injection: {}", std::io::Error::last_os_error());
    }
}

/// Fails system calls of a test's threads as its fault windows say ([`Injector::fault`]).
pub struct Injector {
    shared: Arc<Shared>,
    /// The calls its filter asks about: what its rules may name.
    calls: Vec<Call>,
}

impl Injector {
    /// Filters this thread, and every thread and process it starts from now on, asking about the
    /// calls `rules` name, which fault windows of those rules may fail, from draws of `seed`. Call it
    /// first, before the thread starts any whose calls a fault window is to fail: a daemon's runtime
    /// built before isn't filtered ([`Injector::unfiltered`]). For as long as the process lives.
    pub fn install<'a>(rules: impl IntoIterator<Item = &'a Rule>, seed: u64) -> Arc<Self> {
        let mut calls: Vec<Call> = Vec::new();
        for rule in rules {
            for (call, _) in &rule.calls {
                if !calls.contains(call) {
                    calls.push(call.clone());
                }
            }
        }
        // SAFETY: Makes an eventfd, owned below.
        let ended = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        assert!(ended >= 0, "an eventfd: {}", std::io::Error::last_os_error());
        let shared = Arc::new(Shared {
            active: Mutex::new(Vec::new()),
            exempt: Mutex::new(BTreeSet::new()),
            asked: Mutex::new(calls.iter().map(|call| (call.nr, 0)).collect()),
            rng: Mutex::new(Rng::new(seed)),
            next: std::sync::atomic::AtomicU64::new(0),
            // SAFETY: Just made, owned here.
            ended: unsafe { OwnedFd::from_raw_fd(ended) },
        });
        // Started before the filter, which it is not under: given the listener once made.
        let (give, listener) = std::sync::mpsc::sync_channel::<Listener>(1);
        let supervised = shared.clone();
        std::thread::Builder::new()
            .name("fault injection".into())
            .spawn(move || {
                // Never given only if the filter failed, which panics the test.
                if let Ok(listener) = listener.recv() {
                    supervise(&supervised, &listener);
                }
            })
            .expect("starting the fault injection's supervisor");
        let program = seccomp::program(&calls, libc::SECCOMP_RET_USER_NOTIF);
        let listener = seccomp::filter_thread_notifying(&program)
            .unwrap_or_else(|err| panic!("filtering the test's system calls: {err}"));
        give.send(listener).expect("the fault injection's supervisor started");
        Arc::new(Self { shared, calls })
    }

    /// Has the calls of this thread never fail: the test's own, as it plays a VM process or a
    /// guest that the daemon serves. Until the thread ends; a thread it starts is not exempt.
    pub fn exempt(&self) {
        // SAFETY: Plain system call.
        let tid = unsafe { libc::gettid() };
        self.shared.exempt.lock().unwrap().insert(tid);
    }

    /// Fails the calls `rule` names as it says, until the fault window returned is dropped. Each call
    /// it names must be one the injector was installed for.
    pub fn fault(&self, rule: Rule) -> FaultWindow {
        for (call, _) in &rule.calls {
            assert!(self.calls.contains(call), "{call:?}: not a call the injector asks about");
        }
        let id = self.shared.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Every count the supervisor may make, made: it allocates none.
        let counts = rule.calls.iter().flat_map(|(call, errors)| {
            let errors = if rule.stalls { &[0][..] } else { errors.as_slice() };
            errors.iter().map(|&errno| ((call.nr, errno), 0))
        });
        let failed = Arc::new(Mutex::new(Failed(counts.collect())));
        let active = Active { id, rule, failed: failed.clone() };
        self.shared.active.lock().unwrap().push(active);
        FaultWindow { shared: self.shared.clone(), id, failed }
    }

    /// How many calls it was asked about so far, by number: what the test's filter saw.
    pub fn asked(&self) -> BTreeMap<libc::c_long, u64> {
        self.shared
            .asked
            .lock()
            .unwrap()
            .iter()
            .filter(|&(_, &count)| count > 0)
            .map(|(&nr, &count)| (nr, count))
            .collect()
    }

    /// The names of this process's threads its filter doesn't filter, but its own supervisor and
    /// the process's main thread, the test harness's, which waits for the test's: started before
    /// it, or by a thread that was. A daemon's thread among them would have its calls go on
    /// whatever a fault window says.
    pub fn unfiltered() -> Vec<String> {
        let mut unfiltered = Vec::new();
        let main = std::process::id().to_string();
        let tasks = std::fs::read_dir("/proc/self/task").expect("reading /proc/self/task");
        for task in tasks.flatten() {
            if task.file_name().to_str() == Some(main.as_str()) {
                continue;
            }
            let path = task.path();
            let name = std::fs::read_to_string(path.join("comm")).unwrap_or_default();
            let name = name.trim_end().to_owned();
            let status = std::fs::read_to_string(path.join("status")).unwrap_or_default();
            // Mode 2: under a filter.
            let filtered = status.lines().any(|line| line == "Seccomp:\t2");
            if !filtered && name != "fault injection" {
                unfiltered.push(name);
            }
        }
        unfiltered
    }
}

/// A rule in force until dropped ([`Injector::fault`]).
pub struct FaultWindow {
    shared: Arc<Shared>,
    id: u64,
    failed: Arc<Mutex<Failed>>,
}

impl FaultWindow {
    /// What it failed so far.
    pub fn failed(&self) -> Failed {
        Failed(
            self.failed
                .lock()
                .unwrap()
                .0
                .iter()
                .filter(|&(_, &count)| count > 0)
                .map(|(&key, &count)| (key, count))
                .collect(),
        )
    }

    /// Ends it, and what it failed: all of it, as the supervisor fails a call holding the rules in
    /// force, which ending it waits for.
    pub fn end(self) -> Failed {
        let failed = self.failed.clone();
        drop(self);
        Failed(
            failed
                .lock()
                .unwrap()
                .0
                .iter()
                .filter(|&(_, &count)| count > 0)
                .map(|(&key, &count)| (key, count))
                .collect(),
        )
    }
}

impl Drop for FaultWindow {
    fn drop(&mut self) {
        self.shared.active.lock().unwrap().retain(|active| active.id != self.id);
        self.shared.wake();
    }
}

/// Answers every call `listener` is asked about, as the rules in force say, until every thread and
/// process its filter filters is gone.
fn supervise(shared: &Shared, listener: &Listener) {
    // The faults' supervisor's own failures: unanswered, the test's threads would hang, waiting on
    // it, so it ends the process (it can't print: see the module's doc).
    let fatal = |what: &str, err: std::io::Error| -> ! {
        use std::io::Write as _;
        let mut message = [0u8; 256];
        let mut at = &mut message[..];
        // Cut short if longer than its buffer: its start is what matters.
        let _ = writeln!(at, "fault injection: {what}: {err}");
        let len = 256 - at.len();
        // SAFETY: Writes to standard error directly, past its lock, then ends the process.
        unsafe {
            libc::write(2, message.as_ptr().cast(), len);
            libc::abort()
        }
    };
    // The calls held, each by the fault window holding it, until it ends: room made for more than
    // a test's threads hold at once, as it allocates none while they wait.
    let mut held: Vec<(u64, u64)> = Vec::with_capacity(1 << 16);
    loop {
        let notification = match listener.receive_or_woken(shared.ended.as_fd()) {
            Ok(Received::Call(notification)) => notification,
            Ok(Received::Woken) => {
                let mut count = [0u8; 8];
                // SAFETY: Reads the eventfd's count into `count`, its size, which zeroes it.
                unsafe { libc::read(shared.ended.as_raw_fd(), count.as_mut_ptr().cast(), 8) };
                let active = shared.active.lock().unwrap();
                held.retain(|&(window, id)| {
                    if active.iter().any(|active| active.id == window) {
                        return true;
                    }
                    if let Err(err) = listener.answer(id, Answer::Continue) {
                        fatal("letting a held call go on", err);
                    }
                    false
                });
                continue;
            }
            Ok(Received::Gone) => return,
            Err(err) => fatal("receiving a call", err),
        };
        match decide(shared, &notification) {
            Decision::Answer(answer) => {
                if let Err(err) = listener.answer(notification.id, answer) {
                    fatal("answering a call", err);
                }
            }
            Decision::Hold(window) => {
                if held.len() == held.capacity() {
                    fatal("holding a call", std::io::ErrorKind::OutOfMemory.into());
                }
                held.push((window, notification.id));
            }
        }
    }
}

/// What a call asked about gets.
enum Decision {
    Answer(Answer),
    /// Held, unanswered, until the fault window it names ends.
    Hold(u64),
}

/// What `notification`'s call gets: the first rule in force that fails it, or holds it, does, if
/// its draw says; every other goes on.
fn decide(shared: &Shared, notification: &Notification) -> Decision {
    // Waking the supervisor as a fault window ends: exempt by construction, so any thread may drop
    // a fault window even while another write rule is in force without `under`.
    if notification.nr == libc::SYS_write && notification.args[0] == shared.ended.as_raw_fd() as u64
    {
        return Decision::Answer(Answer::Continue);
    }
    if let Some(asked) = shared.asked.lock().unwrap().get_mut(&notification.nr) {
        *asked += 1;
    }
    if shared.exempt.lock().unwrap().contains(&notification.tid) {
        return Decision::Answer(Answer::Continue);
    }
    let active = shared.active.lock().unwrap();
    // Read once, if a rule asks: the thread's name, the descriptor's path.
    let mut name = None;
    let mut path = None;
    for Active { id, rule, failed } in active.iter() {
        let Some(errors) = rule.errors_of(notification) else { continue };
        if rule.threads != Threads::All {
            let name = name.get_or_insert_with(|| ProcRead::link_or_file(notification.tid, None));
            if !rule.threads.take(name.text()) {
                continue;
            }
        }
        if let Some(dir) = &rule.under {
            let Ok(fd) = i32::try_from(notification.args[0]) else { continue };
            if fd < 0 {
                continue;
            }
            let path =
                path.get_or_insert_with(|| ProcRead::link_or_file(notification.tid, Some(fd)));
            // A file's: a socket's or a pipe's link is no path.
            if !(path.text().starts_with('/') && Path::new(path.text()).starts_with(dir)) {
                continue;
            }
        }
        let mut rng = shared.rng.lock().unwrap();
        if !rng.chance(rule.odds) {
            continue;
        }
        let count = |errno: i32| {
            if let Some(count) = failed.lock().unwrap().0.get_mut(&(notification.nr, errno)) {
                *count += 1;
            }
        };
        if rule.stalls {
            count(0);
            return Decision::Hold(*id);
        }
        let errno = *rng.pick(errors);
        count(errno);
        return Decision::Answer(Answer::Fail(errno));
    }
    Decision::Answer(Answer::Continue)
}

/// What the supervisor read of `/proc`, in a buffer on its stack: a thread's name, or the link
/// of one of its descriptors; empty if the thread or the descriptor has gone.
struct ProcRead {
    bytes: [u8; 4096],
    len: usize,
}

impl ProcRead {
    /// The name of the thread `tid` (`/proc/<tid>/comm`), its newline cut; or, given `fd`, the
    /// link of its descriptor `fd` (`/proc/<tid>/fd/<fd>`).
    fn link_or_file(tid: libc::pid_t, fd: Option<i32>) -> Self {
        use std::io::Write as _;
        let mut read = Self { bytes: [0; 4096], len: 0 };
        let mut path = [0u8; 64];
        let mut at = &mut path[..];
        // It fits: "/proc/", two numbers of 10 digits, "/fd/", a nul.
        let written = match fd {
            Some(fd) => write!(at, "/proc/{tid}/fd/{fd}\0"),
            None => write!(at, "/proc/{tid}/comm\0"),
        };
        written.expect("a path of /proc, in 64 bytes");
        let (bytes, len) = (read.bytes.as_mut_ptr(), read.bytes.len());
        // SAFETY: Plain system calls on the nul-terminated path above and the buffer this owns, of
        // its length; a descriptor opened is closed.
        let got = unsafe {
            match fd {
                Some(_) => libc::readlink(path.as_ptr().cast(), bytes.cast(), len),
                None => {
                    let file = libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
                    if file < 0 {
                        return read;
                    }
                    let got = libc::read(file, bytes.cast(), len);
                    libc::close(file);
                    got
                }
            }
        };
        read.len = usize::try_from(got).unwrap_or(0);
        if fd.is_none() && read.bytes[..read.len].ends_with(b"\n") {
            read.len -= 1;
        }
        read
    }

    /// What it read, if text; empty otherwise.
    fn text(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Board 15000 (hotbed review 240): dropping a fault window from a non-exempt thread while an
    /// unfiltered write-stalling rule is in force never hangs or panics on the eventfd wake.
    #[test]
    fn dropping_a_window_on_a_filtered_thread_does_not_hang_under_stalled_writes() {
        let stalled = Rule::stalled_disk();
        let no_space = Rule::no_space();
        let injector = Injector::install([&stalled, &no_space], 1);
        injector.exempt();
        let stall_window = injector.fault(stalled);
        let second = injector.fault(no_space);
        // Spawned thread is filtered and NOT exempt; dropping `second` writes to `ended`.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            drop(second);
            let _ = done_tx.send(());
        });
        assert!(
            done_rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
            "dropping a window on a filtered thread hung under an active write stall"
        );
        handle.join().unwrap();
        drop(stall_window);
    }
}
