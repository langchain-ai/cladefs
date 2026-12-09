// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A program's databases across its daemon's going (board 16879, hotbed review 975): a connection
//! that held a cell's database as its daemon drained fails from then on, while new connections of
//! the program, by the same URI, open the cell again on the daemon that serves it next, rather than
//! being handed the dead opening; and the dead one's close lets nothing of the new go.

#![cfg(target_os = "linux")]

mod common;

use cladefs::cladefsd::Daemon;
use common::{grant, load, open, rows, sqlite_cell};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;

/// A daemon of this process's own, as a host runs one, on the disk `disk` of `dir`, serving VM
/// processes at `socket` and its control API beside it: the daemon, and a client of its control
/// API.
fn host(dir: &Path, disk: &str, socket: &Path) -> (Arc<Daemon>, cladefs::testing::Control) {
    let daemon = Daemon::new();
    daemon.configure_disks(&[dir.join(disk)]).unwrap();
    // The last daemon's socket, at the path the program's URIs name.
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

#[test]
fn new_connections_open_a_cell_again_once_its_daemon_went() {
    // A socket's path is short (SUN_LEN): in the system's temporary directory.
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    // SAFETY: before this process starts any other thread.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let socket = dir.path().join("vm.sock");
    let (first, control) = host(dir.path(), "disk1", &socket);
    let cell = sqlite_cell(&control, None);
    load(None);
    let name = grant(&socket, &cell.to_string()).unwrap();

    // A connection holding the database as its daemon drains: its commits uploaded, its
    // connection to the daemon ended.
    let stale = open(&name).unwrap();
    stale.execute_batch("CREATE TABLE log (id INTEGER PRIMARY KEY, command TEXT)").unwrap();
    for id in 0..10 {
        stale.execute("INSERT INTO log VALUES (?1, 'true')", [id]).unwrap();
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    // Drained, whatever the program still holds: as a daemon stopping does. Drain unmaps live
    // windows before closing sockets so no peer is caught reaching pages still (board 16949).
    runtime.block_on(first.drain(std::time::Duration::from_secs(10))).unwrap();
    assert_eq!(first.closed_reaching_pages(), 0);

    // The next daemon, at the same socket, takes the cell from the bucket: a new connection by the
    // same name, which the grant ties to the socket, opens it there, with what was committed.
    let (second, control) = host(dir.path(), "disk2", &socket);
    assert_eq!(sqlite_cell(&control, Some(cell)), cell);
    let fresh = open(&name).unwrap();
    assert_eq!(rows(&fresh).unwrap(), 10);
    assert!(rows(&stale).is_err(), "a connection of the drained daemon's still answers");

    // The dead opening's last connection closes, letting nothing of the new go: another connection
    // shares the new opening, which a second opening would be refused (EBUSY).
    drop(stale);
    let other = open(&name).unwrap();
    other.execute("INSERT INTO log VALUES (10, 'echo')", []).unwrap();
    assert_eq!(rows(&fresh).unwrap(), 11);
    drop((fresh, other));
    assert_eq!(rows(&open(&name).unwrap()).unwrap(), 11);
    runtime.block_on(second.drain(std::time::Duration::from_secs(10))).unwrap();
    assert_eq!(second.closed_reaching_pages(), 0);
}
