// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Boards 17372, 17799: `cladefs-unkernel-dax`, spawned as the daemon spawns it
//! (`W2cProcessVm::boot_dax`), runs confined: seccomp on and `PR_SET_NO_NEW_PRIVS` set before its
//! guest boots, with none of its parent's environment but diagnostics, and killed when its parent
//! dies, but not when the thread that spawned it does. Its guest boots, waits and stops under the
//! filter strict (`CLADEFS_CONFINE_STRICT`): a call the allowlist misses would kill it.
//!
//! Needs the helper, which `//crates/unkernel_host:dax_helper_confinement_test` builds and names
//! in `CLADEFS_UNKERNEL_DAX`; Linux only.

#![cfg(target_os = "linux")]

use confine::spawn::CHILD_ENV;
use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use unkernel_host::{CpioBuilder, W2cDaxProcessConfig, W2cProcessVm};

/// A credential of the daemon's, as `cladefsd`'s environment holds its bucket's.
const SECRET: (&str, &str) = ("AWS_SECRET_ACCESS_KEY", "AUDIT_SENTINEL_KMS_SECRET_17372");

/// Set, to the VM socket its helper is to wait on, in the parent process
/// [`the_helper_dies_with_its_parent_not_with_its_spawning_thread`] starts, which spawns a
/// helper and waits to be killed.
const PARENT_ROLE: &str = "CLADEFS_CONFINEMENT_TEST_PARENT";

fn helper() -> PathBuf {
    let built = std::env::var_os("CLADEFS_UNKERNEL_DAX").expect("CLADEFS_UNKERNEL_DAX");
    std::fs::canonicalize(built).unwrap()
}

/// The helper's `/proc` status, or none once it is gone or a zombie.
fn status(pid: libc::pid_t) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let zombie = status.lines().any(|l| l.starts_with("State:") && l.contains('Z'));
    (!zombie).then_some(status)
}

fn field<'a>(status: &'a str, name: &str) -> &'a str {
    let line = status.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("{name}"));
    line[name.len()..].trim()
}

/// Boots the helper over a 1 MiB disk file, its console kept in `console`, with an initrd of an
/// empty `/dev` and no `/init`, as an export's but for its server: the guest's kernel waits for
/// a root device that never comes (`rootwait`), and the helper lives until stopped.
fn boot(console: Arc<Mutex<Vec<u8>>>) -> W2cProcessVm {
    let disk = std::env::temp_dir().join(format!("dax-confinement-{}.img", std::process::id()));
    std::fs::write(&disk, vec![0u8; 1 << 20]).unwrap();
    let mut config = W2cDaxProcessConfig::for_disk_file(helper(), disk.clone());
    let mut initrd = CpioBuilder::with_capacity(1024);
    initrd.add_dir("dev", 0o755).unwrap();
    config.initrd = Some(initrd.finish());
    config.cmdline = Some("console=hvc0 root=/dev/nonexistent rootwait".into());
    config.console_sink = Some(Arc::new(move |chunk| console.lock().unwrap().extend(chunk)));
    let vm = W2cProcessVm::boot_dax(config).unwrap();
    std::fs::remove_file(disk).unwrap();
    vm
}

/// Spawns the helper over the VM socket at `socket`, which accepts its connection and never
/// answers: the helper waits, before its guest boots, for as long as the listener lives.
fn spawn_waiting(socket: PathBuf) -> W2cProcessVm {
    let config = W2cDaxProcessConfig::for_vm_socket(helper(), socket, "0/1".into());
    W2cProcessVm::boot_dax(config).unwrap()
}

/// The helper's seccomp filter and no-new-privileges flag are on before its guest runs; its
/// environment holds none of the daemon's credentials, only what diagnostics need.
#[test]
fn the_helper_runs_confined_with_none_of_the_daemons_environment() {
    if std::env::var_os(PARENT_ROLE).is_some() {
        return;
    }
    // SAFETY: This binary's tests run one at a time (`--test-threads=1`), and no other thread of
    // this test reads the environment meanwhile.
    unsafe {
        std::env::set_var(SECRET.0, SECRET.1);
        std::env::set_var("RUST_BACKTRACE", "1");
        std::env::set_var(confine::STRICT_ENV, "1");
    }
    let console = Arc::new(Mutex::new(Vec::new()));
    let vm = boot(Arc::clone(&console));
    let pid = vm.pid();
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        let Some(status) = status(pid) else {
            panic!(
                "the helper exited ({:?}) before it was seen confined: {}",
                vm.exit_result(),
                String::from_utf8_lossy(&console.lock().unwrap())
            );
        };
        if field(&status, "Seccomp:") == "2" {
            break status;
        }
        assert!(Instant::now() < deadline, "never confined: {status}");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(field(&status, "NoNewPrivs:"), "1");

    let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
    let names: Vec<String> = environ
        .split(|&b| b == 0)
        .filter(|kv| !kv.is_empty())
        .map(|kv| String::from_utf8_lossy(kv.split(|&b| b == b'=').next().unwrap()).into_owned())
        .collect();
    assert!(!environ.windows(SECRET.1.len()).any(|w| w == SECRET.1.as_bytes()), "{names:?}");
    assert!(names.iter().any(|n| n == "RUST_BACKTRACE"), "{names:?}");
    assert!(names.iter().all(|n| CHILD_ENV.contains(&n.as_str())), "{names:?}");
    assert!(names.iter().any(|n| n == confine::STRICT_ENV), "{names:?}");
    let exit = vm.stop().unwrap();
    let console = String::from_utf8_lossy(&console.lock().unwrap()).into_owned();
    assert!(!console.contains(confine::REFUSAL_MARKER), "{console}");
    assert!(
        exit.as_ref().is_none_or(|e| e.code != 128 + libc::SIGSYS as u32),
        "{exit:?}: {console}"
    );
}

/// The helper outlives the thread that spawned it (`PR_SET_PDEATHSIG` fires on the forking
/// thread's exit, and a Tokio blocking thread exits once idle), and dies with its parent process,
/// whatever it is doing: here waiting on a VM socket that never answers, which no stop reaches.
#[test]
fn the_helper_dies_with_its_parent_not_with_its_spawning_thread() {
    if let Some(socket) = std::env::var_os(PARENT_ROLE) {
        // Spawned from a thread that exits at once, as a Tokio blocking thread does once idle.
        let socket = PathBuf::from(socket);
        let vm = std::thread::spawn(move || spawn_waiting(socket)).join().unwrap();
        // A helper tied to that thread would be dying now.
        std::thread::sleep(Duration::from_secs(1));
        if let Some(exit) = vm.exit_result() {
            println!("helper-exited {exit:?}");
        }
        println!("helper-pid {}", vm.pid());
        // Killed by the test below.
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    /// The parent process, killed however the test ends: one left running would hold the test
    /// log's pipe open, and the test runner with it.
    struct Parent(std::process::Child);
    impl Drop for Parent {
        fn drop(&mut self) {
            // Killing and reaping a process this test started; it may be gone already.
            let _ = self.0.kill();
            // As above.
            let _ = self.0.wait();
        }
    }
    // The VM socket outlives the parent, here: its death alone must end the helper, which would
    // otherwise go on waiting.
    let dir = std::env::temp_dir().join(format!("dax-waiting-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("vm.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut parent = Parent(
        Command::new(exe)
            .args([
                "--exact",
                "the_helper_dies_with_its_parent_not_with_its_spawning_thread",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PARENT_ROLE, &socket)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // libtest prints `test NAME ... ` before running it, with no newline: the pid follows it.
    let mut lines = BufReader::new(parent.0.stdout.take().unwrap()).lines();
    let pid: libc::pid_t = loop {
        let line = lines.next().expect("the parent printed its helper's pid").unwrap();
        if let Some((_, exited)) = line.split_once("helper-exited ") {
            panic!("the helper died after the thread that spawned it exited: {exited}");
        }
        if let Some((_, pid)) = line.split_once("helper-pid ") {
            break pid.trim().parse().unwrap();
        }
    };
    assert!(status(pid).is_some(), "the helper died after the thread that spawned it exited");
    parent.0.kill().unwrap();
    parent.0.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while status(pid).is_some() {
        assert!(Instant::now() < deadline, "the helper outlived its parent");
        std::thread::sleep(Duration::from_millis(10));
    }
}
