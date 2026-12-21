// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! SQL transactions through the real SQLite VFS, guest wire and simulated daemons (board 18347).

use super::device::MadsimGuestDevice;
use super::{CreateCellRequest, Ended, connect, guest, hosts, manager, restart_host, world};
use block_device::BlockDevice;
use cladefs::cladefsd::control::proto::{CellKind, MakeVersionRequest};
use cladefs::cladefsd::guest::Guest;
use cladefs::{CellId, Commit};
use extent_device::DeviceHolder;
use rusqlite::Connection;
use sqlite_cladefs::{Options, simulation::run};
use std::cell::Cell;
use std::future::poll_fn;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;

pub(super) const CAPACITY: u64 = 16 << 20;

fn device(g: &Arc<Guest>, cell: CellId, read_only: bool) -> DeviceHolder {
    DeviceHolder::new(MadsimGuestDevice::new(
        g.clone(),
        cell.id,
        CAPACITY,
        Arc::default(),
        read_only,
    ))
}

fn check(db: &Connection) -> rusqlite::Result<()> {
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    assert_eq!(integrity, "ok");
    let mut statement = db.prepare("SELECT id, value, payload FROM items ORDER BY id")?;
    let mut rows = statement.query([])?;
    for id in 1..=32 {
        let row = rows.next()?.expect("missing committed row");
        assert_eq!(row.get::<_, i32>(0)?, id);
        assert_eq!(row.get::<_, i32>(1)?, id * 7);
        assert_eq!(row.get::<_, Vec<u8>>(2)?, vec![id as u8; 4096]);
    }
    assert!(rows.next()?.is_none(), "uncommitted rows survived");
    Ok(())
}

async fn read_snapshot(cell: CellId, version: u64) {
    let g = Arc::new(guest().await);
    g.open_sqlite_version(cell, version).await.unwrap();
    let bytes = run(device(&g, cell, true), Options::default(), |db| {
        check(db)?;
        let error = db.execute("DELETE FROM items", []).unwrap_err();
        assert_eq!(error.sqlite_error_code(), Some(rusqlite::ErrorCode::ReadOnly));
        db.query_row(
            "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
            [],
            |row| row.get::<_, i64>(0),
        )
    })
    .await
    .unwrap();
    // SQLite can ignore trailing pages. Check the uploaded length independently of its header.
    let blocks = BlockDevice::open_read_only_async(device(&g, cell, true), Options::default())
        .await
        .unwrap();
    assert_eq!(blocks.size().unwrap(), u64::try_from(bytes).unwrap());
    drop(blocks);
    Arc::into_inner(g).unwrap().close();
}

pub(super) async fn seed_database(cell: CellId) -> Arc<Guest> {
    let g = Arc::new(guest().await);
    g.open_sqlite_cell(cell).await.unwrap();
    run(device(&g, cell, false), Options::default(), |db| {
        // Force xTruncate on the main database through the coroutine before reopening it.
        db.execute_batch("PRAGMA auto_vacuum = FULL;")?;
        db.execute_batch("BEGIN; CREATE TABLE items(id INTEGER PRIMARY KEY, value, payload);")?;
        for id in 1..=32 {
            db.execute(
                "INSERT INTO items VALUES (?, ?, ?)",
                rusqlite::params![id, id * 7, vec![id as u8; 4096]],
            )?;
        }
        db.execute_batch("COMMIT; BEGIN; DELETE FROM items; ROLLBACK;")?;
        db.execute_batch("CREATE TABLE scratch AS SELECT * FROM items;")?;
        let pages = || db.query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0));
        let before = pages()?;
        db.execute_batch("DROP TABLE scratch;")?;
        assert!(pages()? < before);
        check(db)
    })
    .await
    .unwrap();
    g
}

// Commit on either side of the last live round. An older but internally
// consistent database would also pass integrity_check.
pub(super) async fn migration_marker(g: &Arc<Guest>, cell: CellId, first: bool) {
    run(device(g, cell, false), Options::default(), move |db| {
        if first {
            db.execute_batch("CREATE TABLE migration(n INTEGER); INSERT INTO migration VALUES(1)")
        } else {
            db.execute_batch("UPDATE migration SET n = n + 1")
        }
    })
    .await
    .unwrap();
}

pub(super) async fn check_migration_marker(cell: CellId) {
    let g = Arc::new(guest().await);
    g.open_sqlite_cell(cell).await.unwrap();
    run(device(&g, cell, false), Options::default(), |db| {
        check(db)?;
        let n: i64 = db.query_row("SELECT n FROM migration", [], |row| row.get(0))?;
        assert_eq!(n, 2);
        Ok(())
    })
    .await
    .unwrap();
    Arc::into_inner(g).unwrap().close();
}

pub(super) async fn check_migrated_database(cell: CellId) {
    let g = Arc::new(guest().await);
    g.open_sqlite_cell(cell).await.unwrap();
    run(device(&g, cell, false), Options::default(), check).await.unwrap();
    Arc::into_inner(g).unwrap().close();
}

async fn write(cell: CellId) {
    let g = seed_database(cell).await;
    g.commit(Commit::Uploaded).await.unwrap();

    // Drop the SQL future at the first pending I/O inside COMMIT. The daemon cannot
    // have published a new root yet: this write spans many small extents. Cancellation
    // must return through SQLite and xClose without issuing a second flush.
    let committing = Rc::new(Cell::new(false));
    let phase = committing.clone();
    let outcome = Rc::new(Cell::new(None));
    let observed = outcome.clone();
    let mut transaction =
        Box::pin(run(device(&g, cell, false), Options { max_extent_blocks: 2 }, move |db| {
            check(db)?;
            db.execute_batch("BEGIN; UPDATE items SET value = -value, payload = zeroblob(4096);")?;
            phase.set(true);
            let result = db.execute_batch("COMMIT");
            observed.set(result.as_ref().err().and_then(rusqlite::Error::sqlite_error_code));
            result
        }));
    poll_fn(|cx| {
        if let Poll::Ready(result) = transaction.as_mut().poll(cx) {
            panic!("expected suspended SQL commit, got {result:?}");
        }
        if committing.get() { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    drop(transaction);
    // Recovery alone cannot tell whether SQLite falsely acknowledged the interrupted write.
    assert_eq!(outcome.get(), Some(rusqlite::ErrorCode::SystemIoFailure));
    Arc::into_inner(g).unwrap().close();
}

#[madsim::test]
async fn sqlite_transactions_survive_cancel_and_restart() {
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts(3, &bucket);
    let ended = Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    let cell = mgr
        .spawn(async {
            let made = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: CAPACITY,
                    kind: CellKind::Sqlite as i32,
                    token: Some(10),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            CellId { tenant: made.tenant, id: made.cell }
        })
        .await
        .unwrap();

    // A coroutine must stay on its original thread. Enter each host before spawning it.
    nodes[0]
        .spawn(async move { madsim::task::spawn_local(write(cell)).await.unwrap() })
        .await
        .unwrap();
    let version = mgr
        .spawn(async move {
            connect(1)
                .await
                .make_version(MakeVersionRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    keep_last: 0,
                })
                .await
                .unwrap()
                .into_inner()
                .version
        })
        .await
        .unwrap();
    restart_host(nodes[0].id()).await;
    let writer = madsim::runtime::Handle::current().get_node(nodes[0].id()).unwrap();
    let recovered = writer.spawn(async move {
        madsim::task::spawn_local(async move {
            let g = Arc::new(guest().await);
            g.open_sqlite_cell(cell).await.unwrap();
            run(device(&g, cell, false), Options::default(), check).await.unwrap();
            Arc::into_inner(g).unwrap().close();
        })
        .await
        .unwrap();
    });
    // Interleave independent SQLite stacks, including two cold immutable version readers.
    let readers = nodes[1..]
        .iter()
        .map(|node| {
            node.spawn(async move {
                madsim::task::spawn_local(read_snapshot(cell, version)).await.unwrap();
            })
        })
        .collect::<Vec<_>>();
    recovered.await.unwrap();
    for reader in readers {
        reader.await.unwrap();
    }
    drop(ended);
    let violations = bucket_cell::buggify::violations();
    assert!(violations.is_empty(), "SQLite protocol violations: {violations:?}");
}
