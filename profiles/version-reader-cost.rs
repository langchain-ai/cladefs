// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Append to crates/cladefsd/src/tests.rs in a clean export of either
// measured revision. Run the command in the corresponding run record.

#[test]
fn measure_named_reader() {
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let cache = root.join("cache");
    host_fs::create_dir_all(&cache).unwrap();
    daemon.configure_part_cache(&[cache], crate::storage::DEFAULT_PART_CACHE_BYTES).unwrap();
    let path = root.join("image");
    let (client, served) = connect(&path, 1 << 24);
    let cell = cladefs_core::CellId { tenant: 0, id: client.cell() };
    for sequence in 1..=16 {
        write(&client, ExtentId { cell: cell.id, sequence }, 0, &pattern(77, BLOCK)).unwrap();
    }
    client.commit(None).unwrap();
    drop(client);
    served.join().unwrap();
    daemon.block_on(async {
        let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
        let version = crate::cells::make_version(daemon, path.clone(), None).await.unwrap();
        crate::cells::sync(daemon, path).await.unwrap();
        let count = || bucket.stats().requests.iter().sum::<u64>();
        let mut readers = Vec::new();
        for i in 0..=8 {
            let before = count();
            let start = std::time::Instant::now();
            crate::cells::fork_of_version(
                daemon,
                cell,
                version,
                root.join(format!("child-{i}")),
                None,
            )
            .await
            .unwrap();
            eprintln!("READER_FORK {} {} {}", i, start.elapsed().as_micros(), count() - before);
            if i == 0 {
                readers.push(crate::cells::pin_version(daemon, (cell, version)).await.unwrap());
            }
        }
        let before = count();
        for _ in 0..32 {
            readers.push(crate::cells::pin_version(daemon, (cell, version)).await.unwrap());
        }
        eprintln!("READER_JOIN {} {}", std::mem::size_of_val(&readers[0]), count() - before);
    });
}
