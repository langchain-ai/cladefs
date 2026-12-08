// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-685.1's spike (doc-24): the bucket protocol under madsim, built with
//! `RUSTFLAGS="--cfg madsim"`: hosts as madsim nodes, each taking a cell's head from a bucket in
//! memory they share, at times the seed decides; one killed and started again, which takes it
//! back. A run of a seed replays (`MADSIM_TEST_CHECK_DETERMINISM=1`).

#![cfg(madsim)]

use bucket_cell::layout::CellId;
use bucket_cell::object_bucket::ObjectBucket;
use bucket_cell::{head, lifecycle};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CELL: CellId = CellId { tenant: 1, id: 3 };

/// Takes `cell`'s head as `holder`, of `token`'s placement: the epoch it took it at.
async fn take(bucket: &ObjectBucket, holder: u64, token: u64) -> Result<u64, String> {
    let cell = CELL;
    let taking = head::Taking { holder, token, ..head::Taking::default() };
    let read = head::read(bucket, cell).await.map_err(|e| e.to_string())?;
    head::take(bucket, cell, read, &taking)
        .await
        .map(|held| held.head.epoch)
        .map_err(|e| e.to_string())
}

#[madsim::test]
async fn hosts_take_a_cells_head_in_turn_and_one_killed_takes_it_back() {
    let bucket = Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""));
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let handle = madsim::runtime::Handle::current();
    let taken = Arc::new(Mutex::new(Vec::new()));
    let mut nodes = Vec::new();
    for host in 1..=3u8 {
        let (bucket, taken) = (bucket.clone(), taken.clone());
        let node = handle
            .create_node()
            .name(format!("host{host}"))
            .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)))
            .init(move || {
                let (bucket, taken) = (bucket.clone(), taken.clone());
                async move {
                    // A random wait, the seed's, then a taking at its placement's token.
                    let wait = madsim::rand::random::<u64>() % 1000;
                    madsim::time::sleep(Duration::from_millis(wait)).await;
                    let token = u64::from(host);
                    let epoch = take(&bucket, 100 + u64::from(host), token).await;
                    taken.lock().unwrap().push((host, epoch));
                }
            })
            .build();
        nodes.push(node);
    }
    madsim::time::sleep(Duration::from_secs(2)).await;
    {
        let taken = taken.lock().unwrap();
        assert_eq!(taken.len(), 3, "{taken:?}");
        // A taking refused is one whose token an earlier placement's exceeds (TASK-39.7).
        let epochs: Vec<u64> = taken.iter().filter_map(|(_, epoch)| epoch.clone().ok()).collect();
        let mut sorted = epochs.clone();
        sorted.dedup();
        assert_eq!(sorted.len(), epochs.len(), "each taking its own epoch: {taken:?}");
    }
    // host3, of the highest token, killed and started again: it takes the cell back, a later epoch.
    node_local::restart(nodes[2].id()).await;
    madsim::time::sleep(Duration::from_secs(2)).await;
    let taken = taken.lock().unwrap();
    assert_eq!(taken.len(), 4, "{taken:?}");
    let (host, again) = taken.last().cloned().unwrap();
    assert_eq!(host, 3);
    let before = taken.iter().filter(|(host, _)| *host == 3).next().unwrap().1.clone().unwrap();
    assert!(again.clone().unwrap() > before, "{taken:?}");
}

/// Regression for MadSim `MADSIM_TEST_CHECK_DETERMINISM=1`: writing a block-aligned range from an
/// unaligned heap pointer must issue the exact same simulated filesystem operations (zero `meta`
/// calls, one `write`) as writing from a page-aligned buffer, so allocator address differences
/// across runs cannot shift simulated disk latency or RNG draws.
#[madsim::test]
async fn whole_block_direct_write_op_counts_ignore_pointer_alignment() {
    use bucket_cell::direct::{Buffer, DIRECT_BLOCK, Tail, bypass, read_at, write_at};
    use std::path::Path;

    let path = Path::new("/direct-align-test-file");
    let file = host_fs::may_block(|| {
        let file =
            host_fs::OpenOptions::new().read(true).write(true).create_new(true).open(path).unwrap();
        bypass(&file, path).unwrap();
        file
    });
    let mut tail = Tail::default();

    let mut aligned_buf = Buffer::new(2 * DIRECT_BLOCK as usize);
    aligned_buf.bytes_mut().fill(0x5A);
    let unaligned_slice = &aligned_buf.bytes()[1..1 + DIRECT_BLOCK as usize];
    assert!(
        !(unaligned_slice.as_ptr() as usize).is_multiple_of(DIRECT_BLOCK as usize),
        "slice must be misaligned to exercise bounce path"
    );

    let aligned_ops = host_fs::may_block(|| {
        let before = host_fs::op_counts();
        write_at(&file, &mut tail, &aligned_buf.bytes()[..DIRECT_BLOCK as usize], 0).unwrap();
        host_fs::op_counts().since(before)
    });
    let unaligned_ops = host_fs::may_block(|| {
        let before = host_fs::op_counts();
        write_at(&file, &mut tail, unaligned_slice, DIRECT_BLOCK).unwrap();
        host_fs::op_counts().since(before)
    });

    assert_eq!(aligned_ops.meta, 0, "whole-block write must not query metadata");
    assert_eq!(aligned_ops.writes, 1, "whole-block write must perform one write");
    assert_eq!(aligned_ops, unaligned_ops, "op counts must not depend on pointer alignment");

    let mut got = vec![0u8; 2 * DIRECT_BLOCK as usize];
    host_fs::may_block(|| read_at(&file, &mut got, 0).unwrap());
    assert_eq!(got, vec![0x5Au8; 2 * DIRECT_BLOCK as usize]);
}
