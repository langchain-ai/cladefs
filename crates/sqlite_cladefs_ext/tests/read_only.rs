// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! End-to-end tests of read-only SQLite cell opens through `libsqlite_cladefs_ext.so`
//! (board 16957):
//!
//! - AC #1: A program on a host that never placed the cell opens it read-only with no fencing
//!   token and reads the latest uploaded bucket state.
//! - AC #2: Read-only opens do not touch the cell's bucket head; a writer placed elsewhere keeps
//!   writing, and a later take at any token >= the last writer's succeeds.
//! - AC #3: Two reader hosts read concurrently while a third host writes, seeing consistent
//!   snapshots without fencing or signalling anyone; expiring GC reader pins exist while open
//!   and are deleted on close.
//! - AC #4: Writes through a read-only open fail with `SQLITE_READONLY` and leave the cell
//!   unchanged.

#![cfg(target_os = "linux")]

mod common;

use cladefs::cladefsd::Daemon;
use cladefs::cladefsd::control::proto::{
    CellKind, CreateCellRequest, ForgetTenantKeysRequest, SyncCellRequest,
};
use common::{grant, grant_readonly, load, make_cell, open, open_ro, open_uri, revoke, rows};
use rusqlite::{ErrorCode, params};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

fn start_host(
    dir: &Path,
    label: &str,
) -> (Arc<Daemon>, PathBuf, PathBuf, cladefs::testing::Control) {
    let daemon = Daemon::new();
    let disk = dir.join(format!("{label}.disk"));
    daemon.configure_disks(std::slice::from_ref(&disk)).unwrap();
    let socket = dir.join(format!("{label}.vm.sock"));
    let listener = UnixListener::bind(&socket).unwrap();
    let serving = daemon.clone();
    std::thread::spawn(move || serving.serve(listener));
    let control_socket = dir.join(format!("{label}.control.sock"));
    let listener = UnixListener::bind(&control_socket).unwrap();
    let tenants = dir.join(format!("{label}.tenants"));
    std::fs::create_dir(&tenants).unwrap();
    let serving = daemon.clone();
    std::thread::spawn(move || serving.serve_control(listener, tenants));
    let control = cladefs::testing::Control::connect(&control_socket).unwrap();
    (daemon, disk, socket, control)
}

fn sync_cell(control: &cladefs::testing::Control, cell: cladefs::CellId) {
    control
        .call(async |client| {
            client.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id }).await
        })
        .unwrap();
}

fn create_sqlite_at_token(
    control: &cladefs::testing::Control,
    cell: Option<cladefs::CellId>,
    token: u64,
) -> cladefs::CellId {
    let request = CreateCellRequest {
        capacity: 1 << 30,
        kind: CellKind::Sqlite as i32,
        tenant: cell.map_or(0, |c| c.tenant),
        cell: cell.map_or(0, |c| c.id),
        token: Some(token),
        ..Default::default()
    };
    let made = control.call(async |client| client.create_cell(request).await).unwrap();
    cladefs::CellId { tenant: made.tenant, id: made.cell }
}

/// Recursively finds every file under `root` whose path matches `pred`.
fn walk_files(root: &Path, pred: &impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    fn visit(dir: &Path, pred: &impl Fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit(&path, pred, out);
            } else if pred(&path) {
                out.push(path);
            }
        }
    }
    visit(root, pred, &mut found);
    found.sort();
    found
}

fn head_snapshot(bucket: &Path) -> (PathBuf, Vec<u8>, SystemTime) {
    let heads = walk_files(bucket, &|p| p.file_name().is_some_and(|n| n == "head"));
    assert_eq!(heads.len(), 1, "expected exactly one cell head in bucket, got {heads:?}");
    let path = heads.into_iter().next().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
    (path, bytes, mtime)
}

fn reader_pins(bucket: &Path) -> Vec<PathBuf> {
    walk_files(bucket, &|p| p.components().any(|c| c.as_os_str() == "reader-pins"))
}

fn count_cell_dirs(disk: &Path) -> usize {
    let cells = disk.join("cells");
    let Ok(entries) = std::fs::read_dir(cells) else { return 0 };
    entries.flatten().count()
}

#[test]
fn read_only_sqlite_opens_without_placement_or_head_writes() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    // SAFETY: before this process starts any other thread.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "10");
    }

    // Three independent daemons sharing one bucket: one writer host and two reader hosts that
    // never place or create the cell.
    let (writer_daemon, _writer_disk, writer_sock, writer_ctl) = start_host(dir.path(), "writer");
    let (reader1_daemon, reader1_disk, reader1_sock, reader1_ctl) =
        start_host(dir.path(), "reader1");
    let (reader2_daemon, reader2_disk, reader2_sock, _reader2_ctl) =
        start_host(dir.path(), "reader2");

    let cell = create_sqlite_at_token(&writer_ctl, None, 10);
    load(None);

    // Writer opens the SQLite cell, writes 200 rows, and uploads them (`SyncCell`).
    let writer_name = grant(&writer_sock, &cell.to_string()).unwrap();
    let writer_conn = open(&writer_name).unwrap();
    writer_conn
        .execute_batch("CREATE TABLE log (id INTEGER PRIMARY KEY, msg TEXT, payload BLOB)")
        .unwrap();
    {
        let tx = writer_conn.unchecked_transaction().unwrap();
        for id in 0..200i64 {
            let payload = vec![(id % 251) as u8; 512];
            tx.execute("INSERT INTO log VALUES (?1, 'batch-1', ?2)", params![id, payload]).unwrap();
        }
        tx.commit().unwrap();
    }
    sync_cell(&writer_ctl, cell);

    // Record the bucket head's exact bytes and modification time before any read-only open.
    let (head_path, head_bytes_before, head_mtime_before) = head_snapshot(&bucket);
    assert!(reader_pins(&bucket).is_empty(), "no reader pins before any read-only open");

    // Distinct capability names for read-write vs read-only grants on the same (socket, cell),
    // idempotent on repeated calls, and independent revoke.
    let writer_ro_name = grant_readonly(&writer_sock, &cell.to_string()).unwrap();
    assert_ne!(writer_ro_name, writer_name);
    assert_eq!(grant_readonly(&writer_sock, &cell.to_string()), Ok(writer_ro_name.clone()));

    let r1_name = grant_readonly(&reader1_sock, &cell.to_string()).unwrap();
    let r2_name = grant_readonly(&reader2_sock, &cell.to_string()).unwrap();

    // AC #1: reader1 and reader2 never placed the cell and hold no token; both open it read-only
    // and read all 200 uploaded rows while creating zero local cell directories.
    let r1_conn = open_ro(&r1_name).unwrap();
    let r2_conn = open_ro(&r2_name).unwrap();
    // A second connection on reader1 shares the same read-only snapshot cleanly.
    let r1_conn_b = open_ro(&r1_name).unwrap();
    // Read-only open on the writer's own host also coexists with the active writer.
    let writer_ro_conn = open_ro(&writer_ro_name).unwrap();

    assert_eq!(rows(&r1_conn).unwrap(), 200);
    assert_eq!(rows(&r1_conn_b).unwrap(), 200);
    assert_eq!(rows(&r2_conn).unwrap(), 200);
    assert_eq!(rows(&writer_ro_conn).unwrap(), 200);
    let checksum: i64 =
        r1_conn.query_row("SELECT sum(length(payload)) FROM log", [], |row| row.get(0)).unwrap();
    assert_eq!(checksum, 200 * 512);

    assert_eq!(count_cell_dirs(&reader1_disk), 0, "reader1 must not create a local cell dir");
    assert_eq!(count_cell_dirs(&reader2_disk), 0, "reader2 must not create a local cell dir");

    // AC #2 (part 1): Read-only opens must not touch the cell's bucket head, and must create
    // disjoint expiring GC reader pins in the bucket while open.
    assert_eq!(std::fs::read(&head_path).unwrap(), head_bytes_before, "head bytes unchanged");
    assert_eq!(
        std::fs::metadata(&head_path).unwrap().modified().unwrap(),
        head_mtime_before,
        "head mtime unchanged"
    );
    let pins_open = reader_pins(&bucket);
    assert_eq!(
        pins_open.len(),
        3,
        "expected 3 live reader pins (reader1, reader2, writer-ro), got {pins_open:?}"
    );

    // AC #4: Writes through a read-only open fail with SQLITE_READONLY both with `mode=ro` and
    // when `mode=ro` is omitted from the URI, leaving the cell unchanged.
    for sql in [
        "INSERT INTO log VALUES (9999, 'denied', x'00')",
        "UPDATE log SET msg = 'denied' WHERE id = 0",
        "DELETE FROM log WHERE id = 0",
        "CREATE TABLE forbidden (id INTEGER PRIMARY KEY)",
    ] {
        let err = r1_conn.execute(sql, []).expect_err("mode=ro write must fail");
        assert_eq!(err.sqlite_error_code(), Some(ErrorCode::ReadOnly), "{sql} with mode=ro: {err}");
    }
    let r1_without_mode_ro = open(&r1_name).unwrap();
    let err = r1_without_mode_ro
        .execute("INSERT INTO log VALUES (9998, 'denied', x'00')", [])
        .expect_err("read-only grant without mode=ro must still refuse writes");
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::ReadOnly), "write without mode=ro: {err}");
    drop(r1_without_mode_ro);

    // AC #3: While reader1 and reader2 read concurrently, the writer host commits & uploads 150
    // more rows. Nobody is fenced or gets EBUSY; open readers continue seeing their consistent
    // 200-row snapshot until closed and reopened.
    {
        let tx = writer_conn.unchecked_transaction().unwrap();
        for id in 200..350i64 {
            let payload = vec![(id % 251) as u8; 512];
            tx.execute("INSERT INTO log VALUES (?1, 'batch-2', ?2)", params![id, payload]).unwrap();
        }
        tx.commit().unwrap();
    }
    sync_cell(&writer_ctl, cell);
    assert_eq!(rows(&writer_conn).unwrap(), 350);

    // Open readers still see their exact consistent 200-row snapshot (and integrity_check passes).
    assert_eq!(rows(&r1_conn).unwrap(), 200);
    assert_eq!(rows(&r2_conn).unwrap(), 200);
    assert_eq!(rows(&writer_ro_conn).unwrap(), 200);
    let integrity: String =
        r1_conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");

    // Closing all read-only handles releases their GC pins cleanly with zero reaching-pages
    // disconnects (board 16949).
    drop((r1_conn, r1_conn_b, r2_conn, writer_ro_conn));
    // Wait briefly for the async Drop/close pin deletion on the daemon's bucket runtime.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !reader_pins(&bucket).is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        reader_pins(&bucket).is_empty(),
        "closing read-only handles must delete all reader pins; left: {:?}",
        reader_pins(&bucket)
    );
    assert_eq!(reader1_daemon.closed_reaching_pages(), 0);
    assert_eq!(reader2_daemon.closed_reaching_pages(), 0);
    assert_eq!(writer_daemon.closed_reaching_pages(), 0);

    // Reopening on reader1 picks up the newly uploaded 350-row snapshot.
    let r1_reopened = open_ro(&r1_name).unwrap();
    assert_eq!(rows(&r1_reopened).unwrap(), 350);
    assert_eq!(reader_pins(&bucket).len(), 1);

    // Revoking the read-only grant stops new opens without affecting writer_name or open handles.
    assert_eq!(revoke(&writer_ro_name), 0);
    assert!(open_ro(&writer_ro_name).is_err(), "revoked read-only grant must not open");
    assert_eq!(rows(&writer_conn).unwrap(), 350);

    // ForgetTenantKeys halts an active read-only open on reader1 with an error on next access.
    reader1_ctl
        .call(async |client| {
            client
                .forget_tenant_keys(ForgetTenantKeysRequest {
                    tenant: cell.tenant,
                    why: "board 16957 revocation test".into(),
                })
                .await
        })
        .unwrap();
    // New read-only open on reader1 after ForgetTenantKeys must fail.
    let r1_post_forget_name = grant_readonly(&reader1_sock, &cell.to_string()).unwrap();
    drop(r1_reopened);
    assert!(
        open_ro(&r1_post_forget_name).is_err(),
        "read-only open must be refused after ForgetTenantKeys"
    );

    // Refused cases: missing cell (ENOENT) and non-SQLite cell (CellKind::Disk -> EINVAL).
    let missing = cladefs::CellId { tenant: 0, id: cell.id + 1000 };
    let missing_name = grant_readonly(&reader2_sock, &missing.to_string()).unwrap();
    let err = open_ro(&missing_name).err().expect("missing cell must fail");
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::CannotOpen));

    let disk_cell = make_cell(&writer_ctl, CellKind::Disk, None);
    sync_cell(&writer_ctl, disk_cell);
    let disk_ro_name = grant_readonly(&reader2_sock, &disk_cell.to_string()).unwrap();
    let err = open_ro(&disk_ro_name).err().expect("disk cell must fail read-only SQLite open");
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::CannotOpen));
    assert!(open_uri(&format!("file:{disk_ro_name}?vfs=cladefs")).is_err());

    // AC #2 (part 2): After closing and syncing the writer, a fourth host takes the cell at the
    // SAME token (10, i.e. >= last writer's token 10) and writes 50 more rows — proving read-only
    // opens never bumped the cell's token or head.
    drop(writer_conn);
    sync_cell(&writer_ctl, cell);
    let (taker_daemon, _taker_disk, taker_sock, taker_ctl) = start_host(dir.path(), "taker");
    assert_eq!(create_sqlite_at_token(&taker_ctl, Some(cell), 10), cell);
    let taker_name = grant(&taker_sock, &cell.to_string()).unwrap();
    let taker_conn = open(&taker_name).unwrap();
    assert_eq!(rows(&taker_conn).unwrap(), 350);
    taker_conn.execute("INSERT INTO log VALUES (350, 'taken-at-same-token', x'ab')", []).unwrap();
    assert_eq!(rows(&taker_conn).unwrap(), 351);
    drop(taker_conn);
    sync_cell(&taker_ctl, cell);

    // Reader2 reopens and sees all 351 rows from the new writer.
    let r2_final = open_ro(&r2_name).unwrap();
    assert_eq!(rows(&r2_final).unwrap(), 351);
    drop(r2_final);

    // Drain every daemon cleanly with zero reaching-pages disconnects.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    for daemon in [&writer_daemon, &reader1_daemon, &reader2_daemon, &taker_daemon] {
        runtime.block_on(daemon.drain(Duration::from_secs(10))).unwrap();
        assert_eq!(daemon.closed_reaching_pages(), 0);
    }
}
