// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Out-of-process tests of `libsqlite_cladefs_ext.so` against a separate `cladefsd` process
//! (board 16949): when the client and daemon have different PIDs, `cladefsd`'s `Peer::connected`
//! tracks the client's pidfd and `Peer::gone` SIGKILLs any peer that hangs up while still
//! reaching pages after `EXITING` (5 s). Both closing a SQLite cell and draining/restarting
//! `cladefsd` must leave a long-lived extension host process alive.

#![cfg(target_os = "linux")]

mod common;

use cladefs::cladefsd::Daemon;
use common::{grant, load, open, rows, sqlite_cell};
use rusqlite::params;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CHILD_SOCKET: &str = "CLADEFS_EXT_TEST_SOCKET";
const CHILD_CELL: &str = "CLADEFS_EXT_TEST_CELL";

/// Longer than `cladefsd`'s `EXITING` (5 s), so a broken peer teardown reliably triggers SIGKILL.
const PAST_EXITING: Duration = Duration::from_millis(6_500);

/// Kills and reaps the child process on drop if the test panics before waiting for it.
struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            // Best-effort cleanup if the parent panicked before reaping the child.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Starts an isolated `Daemon` serving its VM socket at `socket` and its control API beside it.
fn host(dir: &Path, disk: &str, socket: &Path) -> (Arc<Daemon>, cladefs::testing::Control) {
    let daemon = Daemon::new();
    daemon.configure_disks(&[dir.join(disk)]).unwrap();
    if socket.exists() {
        std::fs::remove_file(socket).unwrap();
    }
    let listener = UnixListener::bind(socket).unwrap();
    let serving = daemon.clone();
    std::thread::spawn(move || serving.serve(listener));
    let control_socket = dir.join(format!("{disk}.control.sock"));
    let listener = UnixListener::bind(&control_socket).unwrap();
    let tenants = dir.join(format!("{disk}.tenants"));
    std::fs::create_dir(&tenants).unwrap();
    let serving = daemon.clone();
    std::thread::spawn(move || serving.serve_control(listener, tenants));
    (daemon, cladefs::testing::Control::connect(&control_socket).unwrap())
}

fn spawn_child(helper: &str, socket: &Path, cell: cladefs::CellId) -> ChildGuard {
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", helper, "--ignored", "--nocapture"])
        .env(CHILD_SOCKET, socket)
        .env(CHILD_CELL, cell.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    ChildGuard(Some(child))
}

fn read_marker(stdout: &mut BufReader<std::process::ChildStdout>, expected: &str) {
    let mut line = String::new();
    loop {
        line.clear();
        let n = stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "child exited before printing {expected:?}");
        if line.trim() == expected {
            return;
        }
    }
}

/// Child helper for board 16949 AC #2: open, write, read (mapping pages), close, stay alive past
/// `EXITING`, then reopen and verify durability.
#[test]
#[ignore = "spawned by extension_client_in_another_process_survives_close_and_daemon_drain"]
fn child_open_write_close_and_stay_alive() {
    let (Ok(socket), Ok(cell)) = (std::env::var(CHILD_SOCKET), std::env::var(CHILD_CELL)) else {
        return;
    };
    load(None);
    let name = grant(Path::new(&socket), &cell).unwrap();

    let conn = open(&name).unwrap();
    conn.execute_batch("CREATE TABLE log (id INTEGER PRIMARY KEY, command TEXT, output BLOB)")
        .unwrap();
    {
        let tx = conn.unchecked_transaction().unwrap();
        for id in 0..200i64 {
            let output = vec![id as u8; 512];
            tx.execute("INSERT INTO log VALUES (?1, 'echo', ?2)", params![id, output]).unwrap();
        }
        tx.commit().unwrap();
    }
    // Read back through the DAX window so pages are actively mapped in `cladefsd`.
    assert_eq!(rows(&conn).unwrap(), 200);
    drop(conn);

    println!("CLOSED");
    std::io::stdout().flush().unwrap();

    // Stay alive until the parent finishes sleeping past `EXITING` and asks us to reopen.
    let mut cmd = String::new();
    std::io::stdin().read_line(&mut cmd).unwrap();
    assert_eq!(cmd.trim(), "REOPEN");

    let reopened = open(&name).unwrap();
    assert_eq!(rows(&reopened).unwrap(), 200);
    reopened.execute("INSERT INTO log VALUES (200, 'after', x'01')", []).unwrap();
    assert_eq!(rows(&reopened).unwrap(), 201);
    drop(reopened);

    println!("DONE");
    std::io::stdout().flush().unwrap();
}

/// Child helper for daemon drain/restart: keep a SQLite cell with mapped pages open across
/// `cladefsd` drain, survive past `EXITING`, then reopen on the replacement daemon.
#[test]
#[ignore = "spawned by extension_client_in_another_process_survives_close_and_daemon_drain"]
fn child_survives_daemon_drain() {
    let (Ok(socket), Ok(cell)) = (std::env::var(CHILD_SOCKET), std::env::var(CHILD_CELL)) else {
        return;
    };
    load(None);
    let name = grant(Path::new(&socket), &cell).unwrap();

    let stale = open(&name).unwrap();
    stale
        .execute_batch("CREATE TABLE log (id INTEGER PRIMARY KEY, command TEXT, output BLOB)")
        .unwrap();
    {
        let tx = stale.unchecked_transaction().unwrap();
        for id in 0..100i64 {
            let output = vec![id as u8; 512];
            tx.execute("INSERT INTO log VALUES (?1, 'run', ?2)", params![id, output]).unwrap();
        }
        tx.commit().unwrap();
    }
    assert_eq!(rows(&stale).unwrap(), 100);

    println!("OPENED");
    std::io::stdout().flush().unwrap();

    // Keep `stale` open across the daemon drain and past `EXITING`.
    let mut cmd = String::new();
    std::io::stdin().read_line(&mut cmd).unwrap();
    assert_eq!(cmd.trim(), "REOPEN");

    assert!(rows(&stale).is_err(), "stale connection must fail after daemon drain");
    let fresh = open(&name).unwrap();
    assert_eq!(rows(&fresh).unwrap(), 100);
    fresh.execute("INSERT INTO log VALUES (100, 'reopened', x'02')", []).unwrap();
    assert_eq!(rows(&fresh).unwrap(), 101);
    drop((stale, fresh));

    println!("DONE");
    std::io::stdout().flush().unwrap();
}

fn verify_close_does_not_sigkill(dir: &Path) {
    let socket = dir.join("close.vm.sock");
    let (daemon, control) = host(dir, "disk-close", &socket);
    let cell = sqlite_cell(&control, None);

    let mut guard = spawn_child("child_open_write_close_and_stay_alive", &socket, cell);
    let child = guard.0.as_mut().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stdin = child.stdin.take().unwrap();

    read_marker(&mut stdout, "CLOSED");

    // The cell must be released promptly after close (strictly before `EXITING` = 5 s), not held
    // until a SIGKILL timeout.
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match cladefs::CellClient::connect_cell(&socket, cell) {
            Ok(client) => {
                drop(client);
                break;
            }
            Err(err) if err.errno() == Some(cladefs::Errno::EBUSY) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("reopening closed SQLite cell failed: {err:#}"),
        }
    }

    // Sleep past `EXITING` (5 s) and verify the child process is still alive (not SIGKILLed).
    std::thread::sleep(PAST_EXITING);
    let early_exit = child.try_wait().unwrap();
    assert!(
        early_exit.is_none(),
        "extension process died after closing SQLite cell: {early_exit:?}"
    );

    writeln!(stdin, "REOPEN").unwrap();
    drop(stdin);
    read_marker(&mut stdout, "DONE");

    let status = guard.0.take().unwrap().wait().unwrap();
    assert!(status.success(), "child process failed after reopen: {status:?}");

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(daemon.drain(Duration::from_secs(10))).unwrap();
    assert_eq!(daemon.closed_reaching_pages(), 0);
}

fn verify_daemon_drain_does_not_sigkill(dir: &Path) {
    let socket = dir.join("drain.vm.sock");
    let (first, control) = host(dir, "disk-drain-1", &socket);
    let cell = sqlite_cell(&control, None);

    let mut guard = spawn_child("child_survives_daemon_drain", &socket, cell);
    let child = guard.0.as_mut().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stdin = child.stdin.take().unwrap();

    read_marker(&mut stdout, "OPENED");

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(first.drain(Duration::from_secs(10))).unwrap();
    assert_eq!(first.closed_reaching_pages(), 0);
    let drain_exit = child.try_wait().unwrap();
    assert!(drain_exit.is_none(), "extension process died during daemon drain: {drain_exit:?}");

    // Start replacement daemon on the same socket and take the cell from the bucket.
    let (second, control) = host(dir, "disk-drain-2", &socket);
    assert_eq!(sqlite_cell(&control, Some(cell)), cell);

    // Stay past `EXITING` (5 s) to verify the draining daemon did not signal the child.
    std::thread::sleep(PAST_EXITING);
    let early_exit = child.try_wait().unwrap();
    assert!(early_exit.is_none(), "extension process died after daemon drain: {early_exit:?}");

    writeln!(stdin, "REOPEN").unwrap();
    drop(stdin);
    read_marker(&mut stdout, "DONE");

    let status = guard.0.take().unwrap().wait().unwrap();
    assert!(status.success(), "child process failed after daemon restart: {status:?}");

    runtime.block_on(second.drain(Duration::from_secs(10))).unwrap();
    assert_eq!(second.closed_reaching_pages(), 0);
}

#[test]
fn extension_client_in_another_process_survives_close_and_daemon_drain() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    // SAFETY: before this process starts any other thread.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }

    verify_close_does_not_sigkill(dir.path());
    verify_daemon_drain_does_not_sigkill(dir.path());
}
