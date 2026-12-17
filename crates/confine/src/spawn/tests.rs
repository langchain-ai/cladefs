// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What a spawned child is given, and when it dies. Each test that needs an environment or a
//! death of its own runs in a process of its own: this test binary, started again with
//! [`INNER`] naming the test.

use super::*;
use std::io::{BufRead as _, BufReader};
use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

/// Set, in this test binary started again, to the test it is to run as the inner process.
const INNER: &str = "CONFINE_SPAWN_TEST_INNER";

/// A credential of the parent's, as `cladefsd`'s environment holds its bucket's.
const SECRET: (&str, &str) = ("AWS_SECRET_ACCESS_KEY", "SPAWN_TEST_SENTINEL_17799");

/// Starts this test binary again to run `test` as the inner process, with `env` added.
fn inner(test: &str, env: &[(&str, &str)]) -> std::process::Child {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(INNER, test)
        .stdout(Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    command.spawn().unwrap()
}

/// Whether this process is the inner one of `test`; if so, ends the line libtest started for it
/// (`test NAME ... `, no newline before the test runs), so that the lines it prints are its own.
fn is_inner(test: &str) -> bool {
    let inner = std::env::var_os(INNER).is_some_and(|v| v == test);
    if inner {
        println!();
    }
    inner
}

/// A pipe's ends, neither closing on `exec`: what a careless spawner leaves open.
fn leaky_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    // SAFETY: `fds` is a 2-element array.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: Both were just made, and are this function's.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// The child gets none of its parent's environment but [`CHILD_ENV`] and what its spawner adds,
/// none of its descriptors but its standard streams and those passed (one left open by a careless
/// spawner closes), and no new privileges: unlike a child `Command` spawns as it is.
#[test]
fn a_child_is_given_only_what_its_parent_hands_it() {
    const TEST: &str = "spawn::tests::a_child_is_given_only_what_its_parent_hands_it";
    if is_inner(TEST) {
        let (passed, _passed_w) = leaky_pipe();
        let (leaked, _leaked_w) = leaky_pipe();
        let script = "tr '\\0' '\\n' < /proc/$$/environ | sed 's/^/env /'; \
                      for fd in /proc/self/fd/*; do echo \"fd ${fd##*/}\"; done; \
                      grep NoNewPrivs /proc/self/status";
        let report = |output: Output| String::from_utf8_lossy(&output.stdout).into_owned();
        let mut spawn = Spawn::new("/bin/sh");
        let passed_raw = spawn.pass(passed.as_fd());
        spawn.command().args(["-c", script]).env("ADDED", "1");
        let confined = report(spawn.output().unwrap());
        let plain = report(Command::new("/bin/sh").args(["-c", script]).output().unwrap());
        println!("passed {passed_raw} leaked {}", leaked.as_raw_fd());
        for line in confined.lines() {
            println!("confined {line}");
        }
        for line in plain.lines() {
            println!("plain {line}");
        }
        return;
    }
    let mut child = inner(TEST, &[SECRET, ("RUST_BACKTRACE", "1")]);
    let lines: Vec<String> =
        BufReader::new(child.stdout.take().unwrap()).lines().map(Result::unwrap).collect();
    assert!(child.wait().unwrap().success(), "{lines:#?}");
    let field = |prefix: &str| -> Vec<&str> {
        lines.iter().filter_map(|l| l.strip_prefix(prefix)).collect()
    };
    let numbers = field("passed ")[0];
    let (passed, leaked) = numbers.split_once(" leaked ").unwrap();
    let env: Vec<&str> = field("confined env ");
    let names: Vec<&str> = env.iter().map(|kv| kv.split('=').next().unwrap()).collect();
    let fds: Vec<&str> = field("confined fd ");
    // What the same command spawned plainly gets: the checks below are of something.
    assert!(field("plain env ").iter().any(|kv| kv.contains(SECRET.1)), "{lines:#?}");
    assert!(field("plain fd ").contains(&leaked), "{lines:#?}");
    // A plain child has its parent's flag, which a runner may have set already.
    let parent = std::fs::read_to_string("/proc/self/status").unwrap();
    let parent = parent.lines().find_map(|l| l.strip_prefix("NoNewPrivs:")).unwrap().trim();
    assert!(field("plain NoNewPrivs:").iter().all(|v| v.trim() == parent), "{lines:#?}");

    assert!(!env.iter().any(|kv| kv.contains(SECRET.1)), "{env:?}");
    assert!(names.contains(&"RUST_BACKTRACE") && names.contains(&"ADDED"), "{env:?}");
    let added = ["ADDED"];
    assert!(names.iter().all(|n| CHILD_ENV.contains(n) || added.contains(n)), "{env:?}");
    assert!(fds.contains(&passed), "{fds:?}");
    assert!(!fds.contains(&leaked), "{fds:?}");
    // Its standard streams, the passed pipe, and the one `/proc/self/fd` itself is read through.
    assert!(fds.len() <= 5, "{fds:?}");
    assert_eq!(field("confined NoNewPrivs:").iter().map(|v| v.trim()).collect::<Vec<_>>(), ["1"]);
}

/// A child of [`Spawn::spawn`] outlives the thread that spawned it, and dies with its process.
#[test]
// The inner process leaves its child running on purpose: it dies with that process.
#[allow(clippy::zombie_processes)]
fn a_child_dies_with_its_process_not_its_spawning_thread() {
    const TEST: &str = "spawn::tests::a_child_dies_with_its_process_not_its_spawning_thread";
    if is_inner(TEST) {
        let child = std::thread::spawn(|| {
            let mut spawn = Spawn::new("/bin/sleep");
            spawn.command().arg("600");
            spawn.spawn().unwrap()
        })
        .join()
        .unwrap();
        // A child tied to that thread would be dying now.
        std::thread::sleep(Duration::from_millis(500));
        println!("child {}", child.id());
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    let mut parent = inner(TEST, &[]);
    let mut lines = BufReader::new(parent.stdout.take().unwrap()).lines();
    let pid: libc::pid_t = loop {
        let line = lines.next().expect("the inner process printed its child").unwrap();
        if let Some(pid) = line.strip_prefix("child ") {
            break pid.trim().parse().unwrap();
        }
    };
    assert!(alive(pid), "the child died with the thread that spawned it");
    parent.kill().unwrap();
    parent.wait().unwrap();
    wait_gone(pid, "the child outlived its process");
}

/// A child of [`Spawn::spawn_waited_here`] dies with the thread that spawned it, which was to
/// wait for it.
#[test]
// The thread that spawns the child leaves it unwaited on purpose; the test reaps it.
#[allow(clippy::zombie_processes)]
fn a_child_waited_here_dies_with_its_thread() {
    let pid = std::thread::spawn(|| {
        let mut spawn = Spawn::new("/bin/sleep");
        spawn.command().arg("600");
        let child = spawn.spawn_waited_here().unwrap();
        // Leaks the child's handle: the thread exits without waiting, as a panic would.
        let pid = child.id();
        std::mem::forget(child);
        pid as libc::pid_t
    })
    .join()
    .unwrap();
    wait_gone(pid, "the child outlived the thread that was to wait for it");
    // Reaps it, a child of this process.
    let mut status = 0;
    // SAFETY: Waits on our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL);
}

/// A standard stream's number is refused as a passed descriptor.
#[test]
fn a_standard_streams_number_is_not_passed() {
    let mut spawn = Spawn::new("/bin/true");
    // SAFETY: Standard input is open for as long as this test.
    spawn.pass(unsafe { BorrowedFd::borrow_raw(0) });
    assert_eq!(spawn.spawn().unwrap_err().raw_os_error(), Some(libc::EBADF));
}

/// Whether `pid` runs, not a zombie.
fn alive(pid: libc::pid_t) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .is_ok_and(|s| !s.lines().any(|l| l.starts_with("State:") && l.contains('Z')))
}

fn wait_gone(pid: libc::pid_t, why: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while alive(pid) {
        assert!(Instant::now() < deadline, "{why}");
        std::thread::sleep(Duration::from_millis(10));
    }
}
