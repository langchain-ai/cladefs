// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! SQLite on a cladefs image, against SQLite on the host's filesystem (TASK-298):
//! `sqlite_workloads`'s workloads, each configuration on a database of its own, made under the
//! workspace's target directory, on the disk the host builds on.
//!
//! Configurations: `extents`, this crate's VFS on an image (`cladefs::Storage`), every commit
//! durable, the image's I/O bypassing the page cache; on Linux, `daemon`, the VFS on a cell an
//! extent daemon on a thread of this process serves, its reads copied from the daemon's window
//! (TASK-300), and `daemon-mmap`, SQLite's memory-mapped reads reading pages there in place; and
//! SQLite's own unix VFS on a file: `delete-full` (rollback journal, `synchronous=FULL`: every
//! commit durable), `wal-full` (WAL, every commit durable) and `wal-normal` (WAL, durable at
//! checkpoints only: no commit is).
//!
//! Usage: sqlite-bench [SCALE], SCALE multiplying the counts (default 1). It prints a table
//! in markdown, a row per configuration and workload.

use cladefs::Storage;
use rusqlite::{Connection, OpenFlags};
use sqlite_cladefs::{Database, Options, register};
use std::path::{Path, PathBuf};

/// Runs every workload on `connection`, printing a row each.
fn workloads(config: &str, connection: &Connection, scale: usize) {
    sqlite_workloads::run(config, connection, scale, |row| println!("{row}"));
}

/// The bytes the files under `path` take.
fn disk_bytes(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path).unwrap();
    if !metadata.is_dir() {
        return metadata.blocks() * 512;
    }
    std::fs::read_dir(path).unwrap().map(|entry| disk_bytes(&entry.unwrap().path())).sum()
}

/// Runs every workload on a database on `database`, with `pragmas`.
fn on_database(config: &str, database: std::sync::Arc<Database>, pragmas: &str, scale: usize) {
    let registration = register(config, database.clone()).unwrap();
    let connection =
        Connection::open_with_flags_and_vfs("bench.db", OpenFlags::default(), config).unwrap();
    connection.execute_batch(pragmas).unwrap();
    workloads(config, &connection, scale);
    drop(connection);
    drop(registration);
    database.close().unwrap();
}

/// An extent daemon serving cells under `root` on a thread of this process, as a host's would
/// from its own, keeping their cells in a file bucket there: its socket.
#[cfg(target_os = "linux")]
fn daemon(root: &Path) -> PathBuf {
    let socket = root.join("cladefsd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || cladefs::cladefsd::serve(listener));
    socket
}

/// The bytes the bucket under `root` the cells keep their objects in takes, if it is there yet.
fn bucket_bytes(root: &Path) -> u64 {
    let bucket = root.join("daemon.bucket");
    if bucket.exists() { disk_bytes(&bucket) } else { 0 }
}

fn main() {
    let scale: usize = std::env::args().nth(1).map_or(1, |scale| scale.parse().expect("a scale"));
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/sqlite-bench");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    // A host of the multi-node system, as the daemon's is, and the image's then: their cells
    // kept in a file bucket here, placement 1.
    // SAFETY: before this process starts any other thread.
    unsafe {
        std::env::set_var(
            "CLADEFSD_BUCKET",
            format!("file://{}/", root.join("daemon.bucket").display()),
        );
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    println!("Databases under {}, scale {scale}.", root.display());
    println!();
    println!("{}", sqlite_workloads::HEADER);

    let mut sizes = Vec::new();
    {
        let image = root.join("extents");
        let device = local_cell::upload::wait_on(Storage::create_sqlite(&image, 64 << 30))
            .unwrap()
            .into_device();
        let database = Database::open(device, Options::default()).unwrap();
        on_database("extents", database, "", scale);
        // The image, and what the bucket its cell is kept in holds (CLADEFSD_BUCKET).
        sizes.push(("extents", disk_bytes(&image) + bucket_bytes(&root)));
    }
    #[cfg(target_os = "linux")]
    {
        let socket = daemon(&root);
        for (config, pragmas) in [("daemon", ""), ("daemon-mmap", "PRAGMA mmap_size = 1073741824")]
        {
            let (cell_dir, before) = (root.join(config), bucket_bytes(&root));
            let database = sqlite_cladefs::daemon::open(
                &socket,
                &cell_dir,
                64 << 30,
                1 << 30,
                Options::default(),
            )
            .unwrap();
            on_database(config, database.clone(), pragmas, scale);
            println!("| {config} | pages read in place | {} | | | | |", database.fetched());
            sizes.push((config, disk_bytes(&cell_dir) + bucket_bytes(&root) - before));
        }
    }
    for (config, pragmas) in [
        ("delete-full", "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL"),
        ("wal-full", "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL"),
        ("wal-normal", "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL"),
    ] {
        let dir = root.join(config);
        std::fs::create_dir_all(&dir).unwrap();
        let connection = Connection::open(dir.join("bench.db")).unwrap();
        connection.execute_batch(pragmas).unwrap();
        workloads(config, &connection, scale);
        drop(connection);
        sizes.push((config, disk_bytes(&dir)));
    }
    println!();
    println!("| config | bytes on disk |");
    println!("|---|---|");
    for (config, bytes) in sizes {
        println!("| {config} | {bytes} |");
    }
}
