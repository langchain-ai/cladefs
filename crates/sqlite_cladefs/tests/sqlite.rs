// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! SQLite on block devices on fake devices (TASK-296).

mod common;

use block_device::testing::CopyingWindow;
use extent_device::DeviceHolder;
use extent_device::fake_device::{Crashes, FakeDevice, Op};
use rand::rngs::StdRng;
use rand::{RngExt as _, SeedableRng as _};
use rusqlite::{Connection, OpenFlags, params};
use sqlite_cladefs::{Database, Options, Registration, register};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const BLOCK: u32 = 4096;
/// A window's bytes, as far as a test's database grows.
const WINDOW: u64 = 64 << 20;

/// A device of 1 GiB at most, as awkward as a cell.
fn device() -> FakeDevice {
    FakeDevice::new(1 << 18, BLOCK)
}

/// How a test's databases read: from the device, or from a window, SQLite's memory-mapped reads
/// reading it in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Device,
    Window,
}

/// Runs `test` in each mode.
fn both(test: impl Fn(Mode)) {
    test(Mode::Device);
    test(Mode::Window);
}

/// A database on `device`, registered as a VFS of a name of its own.
struct Mounted {
    database: Arc<Database>,
    vfs: String,
    mode: Mode,
    _registration: Registration,
}

impl Mounted {
    fn new(device: DeviceHolder, mode: Mode) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let vfs = format!("cladefs-test-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let options = Options::default();
        let database = match mode {
            Mode::Device => Database::open(device, options),
            Mode::Window => {
                Database::open_mapped(device, Box::new(CopyingWindow::new(WINDOW, BLOCK)), options)
            }
        };
        let database = database.expect("opening the database");
        let registration = register(&vfs, database.clone()).expect("registering");
        Self { database, vfs, mode, _registration: registration }
    }

    fn connect(&self, name: &str) -> Connection {
        let connection =
            Connection::open_with_flags_and_vfs(name, OpenFlags::default(), self.vfs.as_str())
                .expect("opening the database");
        if self.mode == Mode::Window {
            connection.execute_batch("PRAGMA mmap_size = 1073741824").unwrap();
        }
        connection
    }

    /// The device as a crash that loses nothing leaves it.
    fn snapshot(&self) -> DeviceHolder {
        self.database.device().snapshot().expect("a snapshot")
    }

    /// The database closed, as a cell's is at its end, and its device as closing left it.
    fn close(self) -> DeviceHolder {
        self.database.close().expect("closing the database");
        self.snapshot()
    }

    /// The bytes the extents the device holds take.
    fn held_bytes(&self) -> u64 {
        let device = self.database.device();
        device.extents().iter().map(|extent| device.extent_len(*extent).unwrap()).sum()
    }

    /// Checks that the device holds just what the database's block device references.
    fn check_extents(&self) {
        assert_eq!(self.database.device().extents(), self.database.extents().unwrap());
    }
}

fn integrity(connection: &Connection) -> String {
    connection.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap()
}

fn rows(connection: &Connection) -> BTreeMap<i64, Vec<u8>> {
    let mut statement = connection.prepare("SELECT k, v FROM t ORDER BY k").unwrap();
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
    rows.map(Result::unwrap).collect()
}

#[test]
fn a_database_reads_back_once_opened_again() {
    both(|mode| {
        let mounted = Mounted::new(DeviceHolder::new(device()), mode);
        let connection = mounted.connect("main.db");
        connection.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)").unwrap();
        for round in 0..20i64 {
            let transaction = connection.unchecked_transaction().unwrap();
            for k in 0..50 {
                let v = vec![(round + k) as u8; 300 + k as usize];
                transaction
                    .execute("INSERT OR REPLACE INTO t VALUES (?1, ?2)", params![k + round * 7, v])
                    .unwrap();
            }
            transaction.commit().unwrap();
        }
        let expected = rows(&connection);
        assert_eq!(expected.len(), 183);
        drop(connection);
        mounted.check_extents();

        let reopened = Mounted::new(mounted.snapshot(), mode);
        let connection = reopened.connect("main.db");
        assert_eq!(integrity(&connection), "ok");
        assert_eq!(rows(&connection), expected);
        reopened.check_extents();
    });
}

/// A fork of a database's device, as of its last commit, holds the database as it was; the fork
/// and the database then change apart, each freeing what it no longer references, the fork what it
/// inherited, and each holds just what it references, before and after opening again.
#[test]
fn forks_and_their_parents_go_their_own_ways() {
    both(|mode| {
        let parent = Mounted::new(DeviceHolder::new(device()), mode);
        let connection = parent.connect("main.db");
        let mut parent_rows = common::fill(&connection);
        let fork = Mounted::new(parent.database.device().fork(7).expect("a fork"), mode);
        let forked = fork.connect("main.db");
        let mut fork_rows = parent_rows.clone();
        common::check(&forked, &fork_rows);

        common::change_parent(&connection, &mut parent_rows);
        common::change_fork(&forked, &mut fork_rows);
        common::check(&connection, &parent_rows);
        common::check(&forked, &fork_rows);
        drop((connection, forked));
        parent.check_extents();
        fork.check_extents();

        for (mounted, rows) in [(parent, parent_rows), (fork, fork_rows)] {
            let reopened = Mounted::new(mounted.snapshot(), mode);
            common::check(&reopened.connect("main.db"), &rows);
            reopened.check_extents();
        }
    });
}

/// A cell holds one database: the name SQLite first opens it by is the database's, and a second,
/// another connection's or ATTACH's, is refused, as it would open the same blocks. Opened again,
/// the database opens by any name, as the cell keeps none.
#[test]
fn a_second_database_is_refused() {
    both(|mode| {
        let mounted = Mounted::new(DeviceHolder::new(device()), mode);
        let connection = mounted.connect("a.db");
        connection.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)").unwrap();
        connection.execute("INSERT INTO t VALUES (3, x'61')", []).unwrap();
        let second =
            Connection::open_with_flags_and_vfs("b.db", OpenFlags::default(), mounted.vfs.as_str());
        assert_eq!(second.unwrap_err().sqlite_error_code(), Some(rusqlite::ErrorCode::CannotOpen));
        let attached = connection.execute_batch("ATTACH 'c.db' AS c");
        assert_eq!(
            attached.unwrap_err().sqlite_error_code(),
            Some(rusqlite::ErrorCode::CannotOpen)
        );
        let refused = mounted.database.open_database("b.db").unwrap_err();
        assert_eq!(
            refused.to_string(),
            "a SQLite cell holds one database, opened as a.db: b.db would be a second"
        );
        // Its own name opens it, as often as asked.
        assert_eq!(rows(&mounted.connect("a.db")), BTreeMap::from([(3, b"a".to_vec())]));
        drop(connection);

        let reopened = Mounted::new(mounted.snapshot(), mode);
        assert_eq!(rows(&reopened.connect("b.db")), BTreeMap::from([(3, b"a".to_vec())]));
        reopened.check_extents();
    });
}

/// A transaction committed is seen by the other connections, and one in progress isn't.
#[test]
fn connections_see_committed_transactions() {
    both(|mode| {
        let mounted = Mounted::new(DeviceHolder::new(device()), mode);
        let writer = mounted.connect("main.db");
        let reader = mounted.connect("main.db");
        writer
            .execute_batch(
                "CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB); INSERT INTO t VALUES (1, x'01')",
            )
            .unwrap();
        writer.execute_batch("BEGIN; INSERT INTO t VALUES (2, x'02')").unwrap();
        assert_eq!(rows(&reader).len(), 1);
        writer.execute_batch("COMMIT").unwrap();
        assert_eq!(rows(&reader).len(), 2);
    });
}

/// A crash at every barrier of a run of transactions leaves the database as of the
/// transactions committed before it, whole, and the device holding what it references alone.
#[test]
fn a_crash_leaves_the_transactions_committed() {
    both(|mode| {
        for seed in 0..4 {
            let crashes = Crashes::new(seed, 1);
            let mounted =
                Mounted::new(DeviceHolder::new(device().record_crashes(crashes.clone())), mode);
            let connection = mounted.connect("main.db");
            connection
                .execute_batch(
                    "PRAGMA cache_size = 20; CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)",
                )
                .unwrap();
            let mut model = BTreeMap::new();
            let mut committed = vec![model.clone()];
            crashes.mark(0);
            for round in 0..40i64 {
                let transaction = connection.unchecked_transaction().unwrap();
                // Inserts, updates and deletes, over enough rows for trees of two levels and more
                // than SQLite's cache holds.
                for k in 0..60 {
                    let key = (k * 37 + round * 11) % 700;
                    let v = vec![round as u8; 200 + (k as usize * 13) % 900];
                    match (k + round) % 5 {
                        0 => {
                            transaction
                                .execute("DELETE FROM t WHERE k = ?1", params![key])
                                .unwrap();
                            model.remove(&key);
                        }
                        _ => {
                            transaction
                                .execute(
                                    "INSERT OR REPLACE INTO t VALUES (?1, ?2)",
                                    params![key, v],
                                )
                                .unwrap();
                            model.insert(key, v);
                        }
                    }
                }
                transaction.commit().unwrap();
                committed.push(model.clone());
                crashes.mark(round as u64 + 1);
            }
            drop(connection);

            let mut recovered = 0;
            for (mark, device) in crashes.take() {
                let reopened = Mounted::new(DeviceHolder::new(device), mode);
                reopened.check_extents();
                let connection = reopened.connect("main.db");
                assert_eq!(integrity(&connection), "ok", "seed {seed}, mark {mark}");
                assert_eq!(rows(&connection), committed[mark as usize], "seed {seed}, mark {mark}");
                recovered += 1;
            }
            assert_eq!(recovered, 40, "seed {seed}");
        }
    });
}

/// What the device holds stays within a bound of the database, however often its pages are
/// written again.
#[test]
fn space_stays_bounded_under_updates() {
    both(|mode| {
        let mounted = Mounted::new(DeviceHolder::new(FakeDevice::new(1 << 18, BLOCK).calm()), mode);
        let connection = mounted.connect("main.db");
        connection.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)").unwrap();
        let transaction = connection.unchecked_transaction().unwrap();
        for k in 0..2000i64 {
            transaction
                .execute("INSERT INTO t VALUES (?1, ?2)", params![k, vec![1u8; 1000]])
                .unwrap();
        }
        transaction.commit().unwrap();
        for round in 0..3000i64 {
            let key = (round * 7919) % 2000;
            connection
                .execute("UPDATE t SET v = ?2 WHERE k = ?1", params![key, vec![round as u8; 1000]])
                .unwrap();
        }
        let size: i64 = connection
            .query_row(
                "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let (size, held) = (size as u64, mounted.held_bytes());
        println!("database {size} bytes, device {held} bytes");
        assert!(held <= size * 3, "the device holds {held} bytes for a database of {size}");
        mounted.check_extents();
    });
}

/// A commit whose root fails fails the database; opened again, it holds the database as of the
/// commit before, and frees what the failed one wrote.
#[test]
fn a_failed_commit_leaves_nothing_behind() {
    both(|mode| {
        let mut device = device();
        let failing = Arc::new(AtomicBool::new(false));
        let fail = failing.clone();
        device.set_op_callback(move |op| match op {
            Op::Flush | Op::PostBarrier if fail.load(Ordering::Relaxed) => {
                Err(anyhow::anyhow!("the device fails"))
            }
            _ => Ok(()),
        });
        let mounted = Mounted::new(DeviceHolder::new(device), mode);
        let connection = mounted.connect("main.db");
        connection
            .execute_batch(
                "CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB); INSERT INTO t VALUES (1, x'01')",
            )
            .unwrap();
        failing.store(true, Ordering::Relaxed);
        let failed = connection.execute("INSERT INTO t VALUES (2, zeroblob(100000))", []);
        assert_eq!(
            failed.unwrap_err().sqlite_error_code(),
            Some(rusqlite::ErrorCode::SystemIoFailure)
        );
        assert_eq!(
            mounted.database.check().unwrap_err().to_string(),
            "the block device failed: committing the block device's root: the device fails"
        );
        let device = mounted.snapshot();
        drop(connection);

        let reopened = Mounted::new(device, mode);
        reopened.check_extents();
        let connection = reopened.connect("main.db");
        assert_eq!(rows(&connection), BTreeMap::from([(1, vec![1])]));
    });
}

/// WAL mode would keep its log in memory, lost in a crash: SQLite keeps the rollback journal.
#[test]
fn wal_mode_is_refused() {
    both(|mode| {
        let mounted = Mounted::new(DeviceHolder::new(device()), mode);
        let connection = mounted.connect("main.db");
        connection.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY)").unwrap();
        let mode: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0)).unwrap();
        assert_eq!(mode, "delete");

        // In exclusive locking mode SQLite needs no shared memory for WAL mode, and takes it, but
        // fails to open the log at the next transaction.
        connection.execute_batch("PRAGMA locking_mode = EXCLUSIVE").unwrap();
        let mode: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0)).unwrap();
        assert_eq!(mode, "wal");
        let inserted = connection.execute("INSERT INTO t VALUES (1)", []);
        assert_eq!(
            inserted.unwrap_err().sqlite_error_code(),
            Some(rusqlite::ErrorCode::CannotOpen)
        );
    });
}

/// Through a window, SQLite reads pages in place, and what a transaction changes reads back as it
/// left it, from the window, once committed, whether or not SQLite held pages as it committed.
#[test]
fn mapped_reads_follow_commits() {
    let mounted = Mounted::new(DeviceHolder::new(device()), Mode::Window);
    let writer = mounted.connect("main.db");
    let reader = mounted.connect("main.db");
    writer.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)").unwrap();
    for k in 0..300i64 {
        writer.execute("INSERT INTO t VALUES (?1, ?2)", params![k, vec![1u8; 500]]).unwrap();
    }
    let before = mounted.database.fetched();
    assert_eq!(rows(&reader).len(), 300);
    assert!(
        mounted.database.fetched() > before + 20,
        "{} pages fetched",
        mounted.database.fetched() - before
    );
    // A reader holding a statement open, its pages fetched, while the writer commits.
    let mut statement = reader.prepare("SELECT v FROM t ORDER BY k").unwrap();
    let mut held = statement.query([]).unwrap();
    let first: Vec<u8> = held.next().unwrap().unwrap().get(0).unwrap();
    assert_eq!(first, vec![1u8; 500]);
    let busy = writer.execute("UPDATE t SET v = ?1", params![vec![2u8; 500]]);
    assert_eq!(busy.unwrap_err().sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy));
    drop(held);
    drop(statement);
    writer.execute("UPDATE t SET v = ?1", params![vec![2u8; 500]]).unwrap();
    let read = rows(&reader);
    assert_eq!(read.len(), 300);
    assert!(read.values().all(|v| *v == vec![2u8; 500]));
    writer.execute_batch("DELETE FROM t WHERE k >= 10; VACUUM").unwrap();
    assert_eq!(rows(&reader), (0..10).map(|k| (k, vec![2u8; 500])).collect());
    assert_eq!(integrity(&reader), "ok");
}

/// A commit leaving more extents unreferenced than a root names, as a VACUUM emptying a database
/// does, lists them in an extent of its own: a crash at each barrier leaves the database as of a
/// transaction, and the device holding what the database does, those extents freed or to be.
#[test]
fn a_commit_freeing_many_extents_lists_them() {
    both(|mode| {
        let crashes = Crashes::new(7, 1);
        let mounted =
            Mounted::new(DeviceHolder::new(device().record_crashes(crashes.clone())), mode);
        let connection = mounted.connect("main.db");
        connection.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)").unwrap();
        for k in 0..400i64 {
            connection
                .execute("INSERT INTO t VALUES (?1, ?2)", params![k, vec![k as u8; 3000]])
                .unwrap();
        }
        let before = rows(&connection);
        let extents = mounted.database.extents().unwrap().len();
        assert!(extents > 64, "{extents} extents");
        // A crash at each transaction's barrier keeps what the transactions before it committed.
        crashes.mark(0);
        connection.execute_batch("DELETE FROM t").unwrap();
        crashes.mark(1);
        connection.execute_batch("VACUUM").unwrap();
        crashes.mark(2);
        connection.execute("INSERT INTO t VALUES (1, x'01')", []).unwrap();
        drop(connection);
        mounted.check_extents();

        let committed = [before, BTreeMap::new(), BTreeMap::new()];
        let mut marks = Vec::new();
        for (mark, device) in crashes.take() {
            let reopened = Mounted::new(DeviceHolder::new(device), mode);
            reopened.check_extents();
            let connection = reopened.connect("main.db");
            assert_eq!(integrity(&connection), "ok", "mark {mark}");
            assert_eq!(rows(&connection), committed[mark as usize], "mark {mark}");
            marks.push(mark);
        }
        // A barrier a transaction, but VACUUM's two: SQLite syncs the database twice in it.
        assert_eq!(marks, vec![0, 1, 1, 2]);
    });
}

/// A database closed and opened again after each round of transactions, rounds that free a few
/// extents or many (DELETE, VACUUM, rewriting every row), opens as its last transaction left it.
/// No test closed a database after a commit whose dying extents its root listed in an extent of
/// their own, which closing freed and opening must read (TASK-540).
#[test]
fn a_database_opens_as_it_was_closed_after_every_kind_of_transaction() {
    both(|mode| {
        let mut rng = StdRng::seed_from_u64(1);
        let mut mounted = Mounted::new(DeviceHolder::new(device()), mode);
        let connection = mounted.connect("main.db");
        connection.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)").unwrap();
        drop(connection);
        for round in 0..12 {
            let connection = mounted.connect("main.db");
            // Transactions of a few rows each, an extent or so each, then one that may free them.
            for _ in 0..rng.random_range(100..250) {
                let transaction = connection.unchecked_transaction().unwrap();
                for _ in 0..rng.random_range(1..8) {
                    let (k, len) = (rng.random_range(0..2000i64), rng.random_range(1..4000usize));
                    transaction
                        .execute(
                            "INSERT OR REPLACE INTO t VALUES (?1, ?2)",
                            params![k, vec![round as u8; len]],
                        )
                        .unwrap();
                }
                transaction.commit().unwrap();
            }
            match rng.random_range(0..3) {
                0 => connection.execute_batch("DELETE FROM t").unwrap(),
                1 => connection.execute_batch("VACUUM").unwrap(),
                _ => connection
                    .execute("UPDATE t SET v = randomblob(length(v))", [])
                    .map(drop)
                    .unwrap(),
            }
            let expected = rows(&connection);
            drop(connection);
            mounted.check_extents();

            mounted = Mounted::new(mounted.close(), mode);
            mounted.check_extents();
            let connection = mounted.connect("main.db");
            assert_eq!(integrity(&connection), "ok", "{mode:?}, round {round}");
            assert_eq!(rows(&connection), expected, "{mode:?}, round {round}");
        }
    });
}

/// A connection SQLite opened on the VFS with none of its files open, an in-memory database's,
/// outlives the registration: SQLite keeps the VFS and calls it after, for the time among others.
/// The VFS freed with the registration, which looked only for files open, SQLite called through
/// freed memory (TASK-444.14; AddressSanitizer shows it, as Miri runs no C).
#[test]
fn a_connection_outlives_its_registration() {
    let database = Database::open(DeviceHolder::new(device()), Options::default()).unwrap();
    let registration = register("cladefs-test-outlived", database).unwrap();
    let connection = Connection::open_with_flags_and_vfs(
        ":memory:",
        OpenFlags::default(),
        "cladefs-test-outlived",
    )
    .unwrap();
    drop(registration);
    let now: f64 = connection.query_row("SELECT julianday('now')", [], |row| row.get(0)).unwrap();
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    // The Julian day of the Unix epoch, and a day's seconds.
    let expected = 2_440_587.5 + since.as_secs_f64() / 86_400.0;
    assert!((now - expected).abs() < 10.0 / 86_400.0, "{now} is not {expected}, within 10 s");
}

/// board 8400: keeping the writer open under `locking_mode=EXCLUSIVE` with `synchronous=OFF`
/// (across every supported rollback journal mode) still flushes each commit to the extent device
/// before `COMMIT` returns so an immediate cell fork sees every committed row.
#[test]
fn forks_see_commits_under_exclusive_locking_and_synchronous_off() {
    both(|mode| {
        for (i, journal_mode) in
            ["DELETE", "TRUNCATE", "PERSIST", "MEMORY", "OFF"].iter().enumerate()
        {
            let parent = Mounted::new(DeviceHolder::new(device()), mode);
            let writer = parent.connect("main.db");
            writer
                .execute_batch(&format!(
                    "PRAGMA locking_mode = EXCLUSIVE;
                     PRAGMA synchronous = OFF;
                     PRAGMA journal_mode = {journal_mode};
                     CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB);"
                ))
                .unwrap();

            writer.execute("INSERT INTO t VALUES (1, x'0102')", []).unwrap();
            assert_eq!(rows(&writer), BTreeMap::from([(1, vec![1, 2])]));

            // Writer stays connected holding its EXCLUSIVE lock; fork immediately after COMMIT.
            let fork1 =
                Mounted::new(parent.database.device().fork(100 + i as u64).expect("fork 1"), mode);
            let reader1 = fork1.connect("main.db");
            assert_eq!(integrity(&reader1), "ok", "{mode:?} {journal_mode} fork1");
            assert_eq!(
                rows(&reader1),
                BTreeMap::from([(1, vec![1, 2])]),
                "{mode:?} {journal_mode} fork1"
            );

            // Second explicit transaction and shrinking VACUUM while still in EXCLUSIVE + OFF.
            writer
                .execute_batch(
                    "BEGIN;
                     INSERT INTO t VALUES (2, zeroblob(65536));
                     COMMIT;
                     DELETE FROM t WHERE k = 2;
                     INSERT INTO t VALUES (3, x'0304');
                     VACUUM;",
                )
                .unwrap();

            let fork2 =
                Mounted::new(parent.database.device().fork(200 + i as u64).expect("fork 2"), mode);
            let reader2 = fork2.connect("main.db");
            assert_eq!(integrity(&reader2), "ok", "{mode:?} {journal_mode} fork2");
            assert_eq!(
                rows(&reader2),
                BTreeMap::from([(1, vec![1, 2]), (3, vec![3, 4])]),
                "{mode:?} {journal_mode} fork2"
            );

            drop((reader1, reader2, writer));
            parent.check_extents();
            fork1.check_extents();
            fork2.check_extents();
        }
    });
}

/// End-to-end daemon regression test (board 19195): reopen a populated daemon-backed SQLite
/// database so its initial pages are demand-faulted as `MAP_PRIVATE` arena mappings
/// (`SqliteStage::inner.backed`), then drive >64 distinct flushes overwriting those pages so
/// `cladefsd`'s `reclaim_dying_safely` sends real `STAGE_REMAP(Private::Keep, [Anew::Map])`
/// notifications while back-to-back async `Ordered` commits proceed. Verifies zero silent
/// corruption both live through `PRAGMA mmap_size` and after reopening.
#[cfg(all(target_os = "linux", not(madsim)))]
#[test]
fn daemon_reclaim_remap_preserves_live_sqlite_writes() {
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    let sock_dir = tempfile::tempdir().unwrap();
    let cell_root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cell_dir = cell_root.path().join("sqlite-reclaim");

    let host = cladefs::Host::new();
    let mut cfg = cladefs::config::Config::default();
    cfg.bucket.url = Some("memory:///sqlite-daemon-reclaim-remap".to_owned());
    cfg.daemon.token = Some(1);
    host.configure(&cfg).unwrap();
    let daemon = cladefs::cladefsd::Daemon::with_host(host);
    let socket = sock_dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let serving = Arc::clone(&daemon);
    std::thread::spawn(move || serving.serve(listener));

    let open_db = |vfs_name: &str| {
        let db = sqlite_cladefs::daemon::open(
            &socket,
            &cell_dir,
            256 << 20,
            64 << 20,
            Options::default(),
        )
        .unwrap();
        let reg = register(vfs_name, db.clone()).unwrap();
        let conn =
            Connection::open_with_flags_and_vfs("main.db", OpenFlags::default(), vfs_name).unwrap();
        conn.execute_batch("PRAGMA mmap_size = 1073741824").unwrap();
        (db, reg, conn)
    };

    // 1. Populate initial rows across many 4 KiB pages and close so they seal into arena extents.
    let mut expected = BTreeMap::new();
    {
        let (db, _reg, conn) = open_db("cladefs-daemon-reclaim-init");
        conn.execute_batch("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)").unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        for k in 0..64i64 {
            let v = vec![(k as u8).wrapping_add(1); 3500];
            tx.execute("INSERT INTO t VALUES (?1, ?2)", params![k, v]).unwrap();
            expected.insert(k, v);
        }
        tx.commit().unwrap();
        drop(conn);
        db.close().unwrap();
    }

    // 2. Reopen and read every row through mmap so all initial database pages are demand-faulted
    //    into `SqliteStage::inner.backed` (arena-backed).
    {
        let (db, _reg, conn) = open_db("cladefs-daemon-reclaim-run");
        assert_eq!(rows(&conn), expected);
        assert!(db.fetched() > 0, "expected mmap xFetch reads to fault initial pages");

        // 3. Drive >64 distinct flushes (> DYING_KEPT = 64) by pacing commits past
        //    `COALESCE_WINDOW` (5 ms), and on every round fire rapid back-to-back async `Ordered`
        //    commits overwriting all initial rows while `reclaim_dying_safely` sends real
        //    `STAGE_REMAP(Private::Keep)` notifications for the retired initial extents.
        for round in 1..=90i64 {
            // Burst 4 rapid transactions back-to-back so async commits sit queued in `BlockQueue`
            // while `run_flusher` flushes earlier batches and triggers `reclaim_dying_safely`.
            for step in 0..4i64 {
                let key = (round * 7 + step * 13) % 64;
                let v = vec![(round as u8).wrapping_mul(3).wrapping_add(step as u8 + 5); 3500];
                conn.execute("UPDATE t SET v = ?2 WHERE k = ?1", params![key, v]).unwrap();
                expected.insert(key, v);
            }
            // Let `run_flusher`'s 5 ms coalesce window flush and advance dying-extent count, then
            // immediately issue another async update to the same key so `WindowMem` moves ahead
            // of the batch currently being flushed/reclaimed.
            std::thread::sleep(Duration::from_millis(7));
            let key = (round * 7) % 64;
            let v = vec![(round as u8).wrapping_mul(11).wrapping_add(17); 3500];
            conn.execute("UPDATE t SET v = ?2 WHERE k = ?1", params![key, v]).unwrap();
            expected.insert(key, v);
        }

        // Also exercise a shrinking VACUUM (triggers `DaemonBlock::truncate`) followed by more
        // updates and flushes.
        conn.execute("DELETE FROM t WHERE k >= 32", []).unwrap();
        expected.retain(|&k, _| k < 32);
        conn.execute_batch("VACUUM").unwrap();
        for round in 91..=110i64 {
            let key = round % 32;
            let v = vec![round as u8; 3500];
            conn.execute("UPDATE t SET v = ?2 WHERE k = ?1", params![key, v]).unwrap();
            expected.insert(key, v);
            std::thread::sleep(Duration::from_millis(8));
        }

        assert_eq!(integrity(&conn), "ok");
        assert_eq!(rows(&conn), expected);
        drop(conn);
        db.close().unwrap();
    }

    // 4. Reopen once more to confirm on-disk durability matches live window state.
    {
        let (db, _reg, conn) = open_db("cladefs-daemon-reclaim-verify");
        assert_eq!(integrity(&conn), "ok");
        assert_eq!(rows(&conn), expected);
        drop(conn);
        db.close().unwrap();
    }
}

/// Regression test (board 19196): `DaemonBlock::truncate` followed by sparse growth before `sync()`
/// must never resurrect pre-truncate bytes—neither live in `WindowMem` (via stale `committed_size`
/// faulting old daemon pages) nor on disk after reopen (via missing intermediate shrink/discard in
/// `sync()`). Covers block-aligned truncates, sub-block / sub-host-page truncates, grow-via-truncate
/// from zero, and partial host-page writes inside the truncated range.
#[cfg(all(target_os = "linux", not(madsim)))]
#[test]
fn daemon_truncate_then_sparse_growth_zeroes_unmapped_blocks() {
    use std::os::unix::net::UnixListener;

    let sock_dir = tempfile::tempdir().unwrap();
    let cell_root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    let host = cladefs::Host::new();
    let mut cfg = cladefs::config::Config::default();
    cfg.bucket.url = Some("memory:///sqlite-daemon-truncate-sparse-growth".to_owned());
    cfg.daemon.token = Some(1);
    host.configure(&cfg).unwrap();
    let daemon = cladefs::cladefsd::Daemon::with_host(host);
    let socket = sock_dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let serving = Arc::clone(&daemon);
    std::thread::spawn(move || serving.serve(listener));

    let open_db = |cell_dir: &std::path::Path| {
        sqlite_cladefs::daemon::open(&socket, cell_dir, 64 << 20, 16 << 20, Options::default())
            .unwrap()
    };
    let read_exact = |db: &Database, offset: u64, len: usize| -> Vec<u8> {
        let mut buf = vec![0xEEu8; len];
        let n = db.read(offset, &mut buf).unwrap();
        assert_eq!(n, len, "short read at offset {offset}");
        buf
    };

    // Case 1: Block-aligned truncate (4096) on unmapped blocks followed by sparse write at 12288
    // without an intermediate sync.
    {
        let cell_dir = cell_root.path().join("case-block-aligned");
        let block0 = vec![0xAAu8; 4096];
        let block1 = vec![0xBBu8; 4096];
        let block2 = vec![0xCCu8; 4096];
        let block3 = vec![0xDDu8; 4096];
        {
            let db = open_db(&cell_dir);
            db.write(0, &block0).unwrap();
            db.write(4096, &block1).unwrap();
            db.write(8192, &block2).unwrap();
            db.write(12288, &block3).unwrap();
            db.sync().unwrap();
            db.close().unwrap();
        }
        // Reopen so blocks 0..4 start completely unmapped.
        {
            let db = open_db(&cell_dir);
            db.truncate(4096).unwrap();
            db.write(12288, b"NEW").unwrap();
            assert_eq!(db.size().unwrap(), 12291);
            assert_eq!(read_exact(&db, 0, 4096), block0);
            assert_eq!(
                read_exact(&db, 4096, 8192),
                vec![0u8; 8192],
                "live read after truncate(4096) + sparse write(12288) resurrected stale bytes"
            );
            assert_eq!(read_exact(&db, 12288, 3), b"NEW");
            db.sync().unwrap();
            db.close().unwrap();
        }
        // Reopen again to verify the daemon persisted zeros across 4096..12288.
        {
            let db = open_db(&cell_dir);
            assert_eq!(db.size().unwrap(), 12291);
            assert_eq!(read_exact(&db, 0, 4096), block0);
            assert_eq!(
                read_exact(&db, 4096, 8192),
                vec![0u8; 8192],
                "reopened read after truncate(4096) + sparse write(12288) resurrected stale bytes"
            );
            assert_eq!(read_exact(&db, 12288, 3), b"NEW");
            db.close().unwrap();
        }
    }

    // Case 2: Sub-block / sub-host-page truncate (2000) on unmapped blocks followed by sparse
    // write at 8192 without an intermediate sync.
    {
        let cell_dir = cell_root.path().join("case-sub-block");
        let block0 = vec![0x11u8; 4096];
        let block1 = vec![0x22u8; 4096];
        let block2 = vec![0x33u8; 4096];
        let block3 = vec![0x44u8; 4096];
        {
            let db = open_db(&cell_dir);
            db.write(0, &block0).unwrap();
            db.write(4096, &block1).unwrap();
            db.write(8192, &block2).unwrap();
            db.write(12288, &block3).unwrap();
            db.sync().unwrap();
            db.close().unwrap();
        }
        // Reopen so block 0..4 start completely unmapped.
        {
            let db = open_db(&cell_dir);
            db.truncate(2000).unwrap();
            db.write(8192, b"NEW").unwrap();
            assert_eq!(db.size().unwrap(), 8195);
            assert_eq!(
                read_exact(&db, 0, 2000),
                vec![0x11u8; 2000],
                "live prefix 0..2000 before sub-block truncate must be preserved"
            );
            assert_eq!(
                read_exact(&db, 2000, 6192),
                vec![0u8; 6192],
                "live read of 2000..8192 after sub-block truncate(2000) resurrected stale bytes"
            );
            assert_eq!(read_exact(&db, 8192, 3), b"NEW");
            db.sync().unwrap();
            db.close().unwrap();
        }
        // Reopen again to verify on-disk state.
        {
            let db = open_db(&cell_dir);
            assert_eq!(db.size().unwrap(), 8195);
            assert_eq!(
                read_exact(&db, 0, 2000),
                vec![0x11u8; 2000],
                "reopened prefix 0..2000 before sub-block truncate must be preserved"
            );
            assert_eq!(
                read_exact(&db, 2000, 6192),
                vec![0u8; 6192],
                "reopened read of 2000..8192 after sub-block truncate(2000) resurrected stale bytes"
            );
            assert_eq!(read_exact(&db, 8192, 3), b"NEW");
            db.close().unwrap();
        }
    }

    // Case 3: Truncate to 0 then grow via truncate (no write), plus partial host-page write
    // inside the previously-committed truncated range.
    {
        let cell_dir = cell_root.path().join("case-partial-hp-and-grow-truncate");
        let host_ps = cladefs::pages::page_size();
        let initial = vec![0x5Au8; (4 * host_ps) as usize];
        {
            let db = open_db(&cell_dir);
            db.write(0, &initial).unwrap();
            db.sync().unwrap();
            db.close().unwrap();
        }
        // Reopen, shrink to `host_ps`, then do a partial host-page write at `2 * host_ps + 128`.
        {
            let db = open_db(&cell_dir);
            db.truncate(host_ps).unwrap();
            db.write(2 * host_ps + 128, b"PARTIAL").unwrap();
            assert_eq!(db.size().unwrap(), 2 * host_ps + 135);
            assert_eq!(read_exact(&db, 0, host_ps as usize), vec![0x5Au8; host_ps as usize]);
            assert_eq!(
                read_exact(&db, host_ps, (host_ps + 128) as usize),
                vec![0u8; (host_ps + 128) as usize],
                "live partial host-page write inside truncated range resurrected stale bytes"
            );
            assert_eq!(read_exact(&db, 2 * host_ps + 128, 7), b"PARTIAL");
            db.sync().unwrap();
            db.close().unwrap();
        }
        // Reopen, verify, then truncate to 0 and grow via truncate to `3 * host_ps`.
        {
            let db = open_db(&cell_dir);
            assert_eq!(db.size().unwrap(), 2 * host_ps + 135);
            assert_eq!(read_exact(&db, 0, host_ps as usize), vec![0x5Au8; host_ps as usize]);
            assert_eq!(
                read_exact(&db, host_ps, (host_ps + 128) as usize),
                vec![0u8; (host_ps + 128) as usize],
                "reopened partial host-page write inside truncated range resurrected stale bytes"
            );
            assert_eq!(read_exact(&db, 2 * host_ps + 128, 7), b"PARTIAL");

            db.truncate(0).unwrap();
            db.truncate(3 * host_ps).unwrap();
            assert_eq!(db.size().unwrap(), 3 * host_ps);
            assert_eq!(
                read_exact(&db, 0, (3 * host_ps) as usize),
                vec![0u8; (3 * host_ps) as usize],
                "live grow-via-truncate after truncate(0) resurrected stale bytes"
            );
            db.sync().unwrap();
            db.close().unwrap();
        }
        {
            let db = open_db(&cell_dir);
            assert_eq!(db.size().unwrap(), 3 * host_ps);
            assert_eq!(
                read_exact(&db, 0, (3 * host_ps) as usize),
                vec![0u8; (3 * host_ps) as usize],
                "reopened grow-via-truncate after truncate(0) resurrected stale bytes"
            );
            db.close().unwrap();
        }
    }
}
