// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The extension's shared library loaded into a program's SQLite, this test's, rusqlite's, as a Go
//! program loads it into its own (board 16879): its VFS registered there, not in a SQLite of the
//! library's; its databases cells of a daemon already running, opened by ID over its socket, each
//! once however many connections open it, and let go as the last closes.

#![cfg(target_os = "linux")]

mod common;

use cladefs::cladefsd::control::proto::CellKind;
use common::{grant, load, make_cell, open, open_uri, revoke, rows, sqlite_cell};
use rusqlite::{ErrorCode, params};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

/// A daemon on a thread of this process, as a host runs its own, a bucket in its memory, and its
/// control API: its VM socket, a client of its control API, and the directory both are in.
fn serve() -> (tempfile::TempDir, PathBuf, cladefs::testing::Control) {
    // SAFETY: before this process starts any other thread.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///sqlite-cladefs-ext");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    // A socket's path is short (SUN_LEN): in the system's temporary directory.
    let dir = tempfile::tempdir().unwrap();
    cladefs::cladefsd::Daemon::process().configure_disks(&[dir.path().join("disk0")]).unwrap();
    let socket = dir.path().join("vm.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || cladefs::cladefsd::serve(listener));
    let control_socket = dir.path().join("control.sock");
    let listener = UnixListener::bind(&control_socket).unwrap();
    let tenants = dir.path().join("tenants");
    std::fs::create_dir(&tenants).unwrap();
    std::thread::spawn(move || cladefs::cladefsd::control::serve_control(listener, tenants));
    let control = cladefs::testing::Control::connect(&control_socket).unwrap();
    (dir, socket, control)
}

#[test]
fn a_programs_sqlite_opens_cells_of_the_running_daemon_through_the_extension() {
    let (_dir, socket, control) = serve();
    let cell = sqlite_cell(&control, None);

    // No VFS before the extension is loaded; loaded into this program's SQLite, by its default
    // entry point, then by the one named after its file, again, which finds it registered.
    assert!(open("0/1").is_err(), "a VFS `cladefs` before loading the extension");
    load(None);
    load(Some("sqlite3_sqlitecladefsext_init"));

    // Granted, by a name of 26 digits of base 32, Crockford's, lower case, the same name granted
    // again.
    let name = grant(&socket, &cell.to_string()).unwrap();
    assert_eq!(name.len(), 26, "{name}");
    let digits = b"0123456789abcdefghjkmnpqrstvwxyz";
    assert!(name.bytes().all(|digit| digits.contains(&digit)), "{name}");
    assert_eq!(grant(&socket, &cell.to_string()), Ok(name.clone()));

    // Written in transactions, read by a second connection, which shares the cell's one opening:
    // a second opening of it would be refused (EBUSY).
    let writer = open(&name).unwrap();
    writer
        .execute_batch("CREATE TABLE log (id INTEGER PRIMARY KEY, command TEXT, output BLOB)")
        .unwrap();
    for batch in 0..8 {
        let transaction = writer.unchecked_transaction().unwrap();
        for at in 0..100 {
            let id = batch * 100 + at;
            let output = vec![id as u8; 512];
            transaction
                .execute("INSERT INTO log VALUES (?1, ?2, ?3)", params![id, "true", output])
                .unwrap();
        }
        transaction.commit().unwrap();
    }
    let reader = open(&name).unwrap();
    assert_eq!(rows(&reader).unwrap(), 800);
    reader.execute("INSERT INTO log VALUES (800, 'echo', x'00')", []).unwrap();
    assert_eq!(rows(&writer).unwrap(), 801);
    // WAL mode is refused: SQLite keeps to the rollback journal.
    let mode: String = writer.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0)).unwrap();
    assert_eq!(mode, "delete");

    // Hostile SQL on a connection reaches no cell but its own (board 16904): neither another
    // SQLite cell of the daemon's, by its ID and socket, as the VFS once opened cells, nor by a
    // name made up; by ATTACH or VACUUM INTO. Another cell, which nothing granted, would open.
    let other = sqlite_cell(&control, None);
    let made_up = "0123456789abcdefghjkmnpqrs";
    for uri in [
        format!("file:{other}?vfs=cladefs&socket={}", socket.display()),
        format!("file:{other}?vfs=cladefs"),
        format!("file:{made_up}?vfs=cladefs"),
        format!("file:{name}-journal?vfs=cladefs"),
    ] {
        let attached = writer.execute("ATTACH ?1 AS other", [&uri]);
        assert!(attached.is_err(), "ATTACH {uri} opened");
        let vacuumed = writer.execute("VACUUM INTO ?1", [&uri]);
        assert!(vacuumed.is_err(), "VACUUM INTO {uri} opened");
    }
    drop((writer, reader));

    // The last connection's close let the cell go cleanly (no mapped pages left at EOF): a VM
    // process opens it at once and the daemon records no reaching-pages disconnects (board 16949).
    drop(cladefs::CellClient::connect_cell(&socket, cell).unwrap());
    assert_eq!(cladefs::cladefsd::Daemon::process().closed_reaching_pages(), 0);

    // Opened again by connections at once, the cell opened once among them, the rows there.
    let threads: Vec<_> = (0..4)
        .map(|thread| {
            let name = name.clone();
            std::thread::spawn(move || {
                let connection = open(&name).unwrap();
                connection.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
                connection
                    .execute("INSERT INTO log VALUES (?1, 'thread', x'01')", [1000 + thread])
                    .unwrap();
                connection
            })
        })
        .collect();
    let connections: Vec<_> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
    assert_eq!(rows(&connections[0]).unwrap(), 805);
    let sum: i64 = connections[0]
        .query_row("SELECT sum(length(output)) FROM log WHERE id < 800", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sum, 800 * 512);

    // Revoked, its name opens nothing more, while the connections that have it open write on.
    assert_eq!(revoke(&name), 0);
    assert_eq!(revoke(&name), libc::ENOENT);
    assert!(open(&name).is_err(), "a revoked name opened");
    connections[0].execute("INSERT INTO log VALUES (2000, 'after', x'02')", []).unwrap();
    assert_eq!(rows(&connections[1]).unwrap(), 806);
    drop(connections);
    drop(cladefs::CellClient::connect_cell(&socket, cell).unwrap());
    assert_eq!(cladefs::cladefsd::Daemon::process().closed_reaching_pages(), 0);

    // Refused: a cell by its ID, as the VFS once opened cells; a name made up; a journal's name; a
    // granted cell the daemon has not; a granted cell of another kind, a VM's disk, which the
    // daemon refuses a SQLite opening of; a grant of no cell, or with no room for the name.
    let refused = |uri: &str| {
        let error = open_uri(uri).err().unwrap_or_else(|| panic!("{uri} opened"));
        assert_eq!(error.sqlite_error_code(), Some(ErrorCode::CannotOpen), "{uri}: {error}");
    };
    refused(&format!("file:{cell}?vfs=cladefs&socket={}", socket.display()));
    refused(&format!("file:{made_up}?vfs=cladefs"));
    refused(&format!("file:{name}-journal?vfs=cladefs"));
    let missing = cladefs::CellId { tenant: 0, id: cell.id + 1000 };
    refused(&format!("file:{}?vfs=cladefs", grant(&socket, &missing.to_string()).unwrap()));
    let disk = make_cell(&control, CellKind::Disk, None);
    refused(&format!("file:{}?vfs=cladefs", grant(&socket, &disk.to_string()).unwrap()));
    assert_eq!(grant(&socket, "not a cell"), Err(libc::EINVAL));
}
