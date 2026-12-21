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

/// Builds deterministic incompressible bytes of length `len` so `extent_frame::framed` keeps a
/// predictable stored size.
fn incompressible(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xa076_1d64_78bd_642f;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Builds a valid framed object with `data_len` bytes of incompressible payload.
fn framed_object(seed: u64, data_len: usize) -> Vec<u8> {
    let id = extent_frame::KeyId { cell: 1, generation: 0 };
    let dek = extent_frame::Secret::from_bytes(&[7; 32]);
    let data = incompressible(seed, data_len);
    extent_frame::framed(&data, b"footer", (&dek, id))
}

/// Extracts the [`bucket_cell::object::Tail`] of a framed object built by [`framed_object`].
fn tail_of(key: &str, framed: &[u8]) -> bucket_cell::object::Tail {
    let trailer_start = framed.len() - extent_frame::TRAILER as usize;
    let frame = extent_frame::Frame::of_trailer(&framed[trailer_start..]).unwrap();
    let range = frame.tail();
    let tail_bytes = framed[range.start as usize..range.end as usize].to_vec();
    bucket_cell::object::Tail::of(key, tail_bytes).unwrap()
}

/// Board 19242: a JBOD shard that booted offline stays `Offline` and not ready (`holdings()`
/// reports `None` for that shard) while superseding reconciliation OR initial `set_budget` fails
/// with `EIO`; once I/O recovers, the next probe completes budget eviction and transitions the
/// shard out of `Offline`.
#[madsim::test]
async fn cold_shard_recovery_stays_offline_and_not_ready_across_reconcile_and_budget_errors() {
    use bucket_cell::cache::{Cache, ShardHealth};
    use std::path::PathBuf;

    let node = madsim::plugin::node();
    let host = bucket_cell::Host::new();
    let dir0 = PathBuf::from("/cold-rec-cache0");
    let dir1 = PathBuf::from("/cold-rec-cache1");

    // Seed dir1 with ~18 KiB of valid cached objects (> 12 KiB per-shard budget we will reopen
    // with), spaced apart in mtime so `obj-old` is evicted first by `set_budget(12 KiB)`.
    {
        let seed_cache = Cache::open_on(&host, &dir1, 64 << 10).await.unwrap();
        for (i, key) in ["obj-old", "obj-mid", "obj-new"].into_iter().enumerate() {
            let framed = framed_object(100 + i as u64, 5600);
            assert!(seed_cache.keep_framed_object(key, &framed).await.unwrap());
            madsim::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            seed_cache.bytes() > (12 << 10),
            "dir1 must exceed the 12 KiB reopen shard budget: {}",
            seed_cache.bytes()
        );
    }

    // Boot 2-shard JBOD cache (24 KiB total = 12 KiB per shard) with dir1 dead so shard 1 boots
    // offline (`Uninitialized`).
    host_fs::faults::kill_disk(node, &dir1);
    let cache =
        Arc::new(Cache::open_all_on(&host, &[dir0.clone(), dir1.clone()], 24 << 10).await.unwrap());
    assert_eq!(cache.shard_states()[1].1, ShardHealth::Offline);
    assert!(cache.holdings().shards[1].is_none());

    // Phase 1: Revive dir1, but fail dir0's `cladefs-superseding` so `Shard::initialize` succeeds
    // while `drop_superseded_found_including` fails with EIO. Shard 1 must remain `Offline` and
    // `holdings().shards[1]` must remain `None` (not expose the pre-reconciliation, pre-budget
    // walk).
    let sup0 = dir0.join("cladefs-superseding");
    host_fs::faults::kill_disk(node, &sup0);
    host_fs::faults::revive_disk(node, &dir1);
    cache.probe_unhealthy().await;
    assert_eq!(
        cache.shard_states()[1].1,
        ShardHealth::Offline,
        "shard 1 must stay Offline after reconciliation EIO"
    );
    assert!(
        cache.holdings().shards[1].is_none(),
        "shard 1 must not be exposed in holdings() while unreconciled: {:?}",
        cache.holdings().shards[1]
    );
    assert!(cache.holdings().bytes.is_none());

    // Phase 2: Heal dir0's `cladefs-superseding`, but fail `obj-old` on dir1 so reconciliation
    // succeeds and `set_budget(12 KiB)` fails with EIO trying to punch/unlink `obj-old`.
    host_fs::faults::revive_disk(node, &sup0);
    let old_file = dir1.join("cladefs-parts/obj-old");
    host_fs::faults::kill_disk(node, &old_file);
    madsim::time::sleep(Duration::from_secs(6)).await;
    cache.probe_unhealthy().await;
    assert_eq!(
        cache.shard_states()[1].1,
        ShardHealth::Offline,
        "shard 1 must stay Offline when cold-recovery set_budget fails with EIO"
    );
    assert!(
        cache.holdings().shards[1].is_none(),
        "shard 1 must stay absent from holdings() when cold-recovery set_budget fails: {:?}",
        cache.holdings().shards[1]
    );

    // Phase 3: Heal `obj-old`. The next probe must retry `set_budget(12 KiB)`, evict shard 1 down
    // to <= 12 KiB, publish it in `holdings()`, and transition it out of `Offline`.
    host_fs::faults::revive_disk(node, &old_file);
    madsim::time::sleep(Duration::from_secs(6)).await;
    cache.probe_unhealthy().await;
    assert_eq!(
        cache.shard_states()[1].1,
        ShardHealth::Returning,
        "shard 1 must transition to Returning once set_budget succeeds"
    );
    let holdings = cache.holdings();
    assert!(holdings.shards[1].is_some(), "recovered shard 1 must be exposed in holdings()");
    assert!(holdings.bytes.is_some());
    assert!(
        cache.bytes() <= (12 << 10),
        "recovered shard 1 must be evicted within its 12 KiB budget, got {}",
        cache.bytes()
    );
}

/// Board 19242: when a small cached object holds only its `TAIL` in live memory while its unwritten
/// `part 0` shares the same 4 KiB filesystem block, `Files::found` (`SEEK_DATA`) counts that
/// phantom part on reopen. If those phantom bytes push the walked shard over its budget,
/// `Cache::open_on`'s `set_budget` evicts an older object's real part; `opened_holdings()` must
/// still reflect what was on disk before `set_budget` so reopen equivalence sees the real parts
/// instead of reporting a spurious missing part.
#[madsim::test]
async fn opened_holdings_reflects_disk_before_shared_block_budget_eviction() {
    use bucket_cell::cache::Cache;
    use std::path::PathBuf;

    let host = bucket_cell::Host::new();
    let dir = PathBuf::from("/shared-block-reopen");
    let budget: u64 = 12 << 10;

    let obj_b = framed_object(1, 4200);
    let obj_c = framed_object(2, 6500);
    // Small object (< 4 KiB total): part 0 and TAIL share filesystem block 0.
    let obj_a = framed_object(3, 2500);
    let tail_a = tail_of("obj-a", &obj_a);
    assert!(
        obj_a.len() <= 4096,
        "obj-a must fit in a single 4 KiB block so part 0 shares block 0 with TAIL: {}",
        obj_a.len()
    );

    let live_holdings = {
        let cache = Cache::open_on(&host, &dir, budget).await.unwrap();
        assert!(cache.keep_framed_object("obj-b", &obj_b).await.unwrap());
        madsim::time::sleep(Duration::from_secs(1)).await;
        assert!(cache.keep_framed_object("obj-c", &obj_c).await.unwrap());
        madsim::time::sleep(Duration::from_secs(1)).await;
        // Keep ONLY obj-a's TAIL (never part 0): block 0 is allocated, live accounts only TAIL.
        cache.keep_tail("obj-a", &tail_a).await.unwrap();
        let holdings = cache.holdings();
        let shard0 = holdings.shards[0].as_ref().unwrap();
        assert!(shard0["obj-b"].contains_key(&0), "live keeps obj-b part 0");
        assert!(shard0["obj-c"].contains_key(&0), "live keeps obj-c part 0");
        assert!(!shard0["obj-a"].contains_key(&0), "live keeps only obj-a TAIL");
        assert!(
            cache.bytes() <= budget
                && cache.bytes() + (obj_a.len() as u64 - tail_a.bytes.len() as u64) > budget,
            "live bytes ({}) must fit in budget ({budget}) while phantom part 0 pushes reopen over budget",
            cache.bytes()
        );
        holdings
    };

    let reopened = Cache::open_on(&host, &dir, budget).await.unwrap();
    // Non-vacuous: today `Files::found` (`SEEK_DATA`) counts `obj-a`'s unwritten part 0 sharing
    // block 0 with its `TAIL` (tracked in board 19248), pushing the walked total past `budget` so
    // `set_budget` evicts `obj-b`'s part 0. Update this setup check once board 19248 is fixed.
    let post_budget = reopened.holdings();
    assert!(
        !post_budget.shards[0].as_ref().unwrap()["obj-b"].contains_key(&0),
        "test setup expects board 19248's set_budget eviction of obj-b part 0 on reopen: {post_budget:?}"
    );
    // `opened_holdings()` must still match live's real parts (obj-b still has part 0).
    let opened = reopened.opened_holdings();
    assert!(
        opened.shards[0].as_ref().unwrap()["obj-b"].contains_key(&0),
        "opened_holdings() must preserve obj-b part 0 before set_budget eviction: live={live_holdings:?}, opened={opened:?}"
    );
}
