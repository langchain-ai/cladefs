// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! End-to-end interoperability tests proving `cladefs_wasm` (browser client + `GatewayBucketKms`)
//! speaks the exact same on-bucket format (`bucket layout` v37, `extent_frame` v3, `block device`
//! v2/v3, `BucketKms`, read evidence, `Kind::Disk`, `Kind::Memory`) as native Linux `cladefsd`
//! (board 15939).

use bucket_cell::bucket::{Bucket, PutMode};
use bucket_cell::bucket_kms::BucketKms;
use bucket_cell::cell::Kind;
use bucket_cell::keys::CachingKms;
use bucket_cell::layout::{self, CellId};
use bucket_cell::testing::{Direct, SimBucket};
use bucket_cell::{Writer, identity, lifecycle};
use cladefs_wasm::{
    CladefsCell, GatewayBucketKms, MemoryPartCache, classify_key, decode_kernel_snapshot_header,
    inspect_head,
};
use extent_keys::kms::master::MasterKeys;
use futures::executor::block_on;
use std::sync::Arc;
use storage_device::ExtentId;

const MASTER_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn init_bucket() -> (Arc<Direct>, MasterKeys) {
    let sim = SimBucket::new();
    let bucket = Arc::new(Direct(sim));
    // Format bucket (writes identity, buckets registry, and current format gates).
    block_on(identity::format(&*bucket, &identity::Details::default())).unwrap();
    let master = MasterKeys::parse(MASTER_HEX, "test").unwrap();
    (bucket, master)
}

#[test]
fn browser_and_native_disk_cell_interoperate_with_fencing_and_prefetch() {
    let (bucket, master) = init_bucket();
    let gw_kms = GatewayBucketKms::new(bucket.clone(), master);

    let base_cell = CellId { tenant: 0, id: (1u64 << 48) | 10 };
    let fork_cell = CellId { tenant: 7, id: (1u64 << 48) | 20 };

    // 1. Create a public base `Kind::Disk` cell (simulating an imported OCI rootfs disk).
    let base_cache = Arc::new(MemoryPartCache::new(16 << 20));
    let base = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &gw_kms,
        base_cache,
        base_cell,
        Kind::Disk,
        128 * 4096,
        100,
        1,
    ))
    .unwrap();

    // Write distinctive boot blocks across multiple pages.
    let mut sector0 = vec![0u8; 8192];
    sector0[..16].copy_from_slice(b"CLADEFS-OCI-BOOT");
    for (i, b) in sector0[16..].iter_mut().enumerate() {
        *b = (i.wrapping_mul(31) ^ 0x5a) as u8;
    }
    let sector_hi = vec![0xABu8; 16384];
    block_on(async {
        base.write(0, &sector0).await.unwrap();
        base.write(64 * 4096, &sector_hi).await.unwrap();
        base.flush().await.unwrap();
    });

    // Cut a shared base version so tenant 7 can fork it.
    let ver = block_on(base.make_version(None)).unwrap();
    block_on(base.share_version(ver.raw_id, true)).unwrap();
    block_on(base.close()).unwrap();

    // 2. Open the base version read-only on a fresh cold cache (zero head writes) and verify bytes.
    let ro_cache = Arc::new(MemoryPartCache::new(16 << 20));
    let ro_base = block_on(CladefsCell::open_read_only(
        bucket.clone(),
        &gw_kms,
        ro_cache,
        base_cell,
        Some(ver.raw_id),
        Some(7),
    ))
    .unwrap();
    assert!(ro_base.is_read_only());
    let mut got0 = vec![0u8; 8192];
    let mut got_hi = vec![0u8; 16384];
    block_on(async {
        assert_eq!(ro_base.read(0, &mut got0).await.unwrap(), 8192);
        assert_eq!(ro_base.read(64 * 4096, &mut got_hi).await.unwrap(), 16384);
        // Reject mutations on read-only base.
        assert!(ro_base.write(0, &[1, 2, 3, 4]).await.is_err());
    });
    assert_eq!(got0, sector0);
    assert_eq!(got_hi, sector_hi);

    // Record boot-window reads from this first cold boot as real encrypted cladefs read evidence.
    let evidence_key = block_on(ro_base.flush_read_evidence(None)).unwrap();
    assert!(evidence_key.is_some(), "read evidence recording must be written for base reads");

    // 3. Fork the shared base version for tenant 7 in O(1), open writable, prefetch boot order.
    let fork_summary = block_on(CladefsCell::<Direct, MemoryPartCache>::fork_version(
        &bucket, &gw_kms, base_cell, ver.raw_id, fork_cell,
    ))
    .unwrap();
    assert_eq!(fork_summary.kind, Some("disk"));
    assert_eq!(fork_summary.origin_parent.as_deref(), Some(base_cell.to_string().as_str()));

    let tab_a_cache = Arc::new(MemoryPartCache::new(16 << 20));
    let tab_a = block_on(CladefsCell::open_writable(
        bucket.clone(),
        &gw_kms,
        tab_a_cache.clone(),
        fork_cell,
        Kind::Disk,
        200,
        10,
    ))
    .unwrap();

    // Boot-order prefetch finds the recorded read evidence and warms the part cache ahead of reads.
    let plan = block_on(tab_a.plan_boot_prefetch(None, &[])).unwrap();
    assert!(plan.recordings >= 1);
    assert!(!plan.items.is_empty(), "boot prefetch plan should list hot base parts");

    // Hostile check: bit-flipped prefetched part must be rejected by CRC32C/AEAD verification.
    let first_item = &plan.items[0];
    let raw_part = block_on(bucket_cell::bucket::get_range(
        &*bucket,
        &first_item.key,
        bucket_cell::bucket::ByteRange::Bounded(
            first_item.offset..first_item.offset + first_item.length,
        ),
    ))
    .unwrap()
    .unwrap();
    let mut corrupted = raw_part.clone();
    corrupted[0] ^= 0xff;
    assert!(
        block_on(tab_a.ingest_prefetched_part(&first_item.key, first_item.part_index, &corrupted))
            .is_err(),
        "corrupted part must fail verification"
    );

    let stats = block_on(tab_a.prefetch_boot_order(None, &[], 4)).unwrap();
    assert!(stats.fetched_parts >= 1);
    assert!(tab_a_cache.part_count() >= 1);

    // Tab A modifies the disk (write + writeZeroes + discard + flush).
    let tab_a_delta = vec![0x42u8; 4096];
    block_on(async {
        tab_a.write(4096, &tab_a_delta).await.unwrap();
        tab_a.write_zeroes(64 * 4096 + 512, 8192).await.unwrap();
        tab_a.discard(68 * 4096, 4096).await.unwrap();
        tab_a.flush().await.unwrap();
    });

    // 4. Native Linux `bucket_cell::Writer` (with real `aws-lc-rs` `BucketKms`) takes over
    //    `fork_cell` at higher fencing token 11 (browser -> Linux handoff!).
    let native_master = MasterKeys::parse(MASTER_HEX, "native").unwrap();
    let native_bkms = Arc::new(BucketKms::new(bucket.clone(), native_master));
    let native_kms = CachingKms::new(native_bkms);

    // Stale token 9 must be refused immediately.
    assert!(
        block_on(Writer::open_under(bucket.clone(), fork_cell, (300, 9), &native_kms)).is_err()
    );

    let native_writer =
        block_on(Writer::open_under(bucket.clone(), fork_cell, (301, 11), &native_kms)).unwrap();
    assert!(native_writer.state().root.is_some(), "native Linux writer recovered browser root");

    // 5. Sleeping browser Tab A wakes up and attempts to commit -> MUST fail with Fenced!
    let fenced_err = block_on(async {
        tab_a.write(2 * 4096, &[0x99u8; 4096]).await.unwrap();
        tab_a.flush().await
    });
    assert!(fenced_err.is_err(), "fenced browser tab must fail flush after Linux takeover");
    assert!(tab_a.is_fenced(), "fenced flag must be set after Error::Fenced");

    // 6. Reopen on a second browser tab (token 12) and verify Tab A's pre-fencing commits survived
    //    intact while Tab A's post-fencing write was rejected.
    let tab_b = block_on(CladefsCell::open_writable(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        fork_cell,
        Kind::Disk,
        201,
        12,
    ))
    .unwrap();
    let mut check_delta = vec![0u8; 4096];
    let mut check_zeroed = vec![0xFFu8; 8192];
    let mut check_unwritten = vec![0xFFu8; 4096];
    block_on(async {
        tab_b.read(4096, &mut check_delta).await.unwrap();
        tab_b.read(64 * 4096 + 512, &mut check_zeroed).await.unwrap();
        tab_b.read(2 * 4096, &mut check_unwritten).await.unwrap();
    });
    assert_eq!(check_delta, tab_a_delta);
    assert!(check_zeroed.iter().all(|&b| b == 0), "writeZeroes range must read back as zeros");
    assert_ne!(check_unwritten, vec![0x99u8; 4096], "fenced write must not be committed");
    block_on(tab_b.close()).unwrap();
}

#[test]
fn memory_cell_kernel_snapshot_save_version_fork_and_restore() {
    let (bucket, master) = init_bucket();
    let gw_kms = GatewayBucketKms::new(bucket.clone(), master);

    let base_mem = CellId { tenant: 0, id: (1u64 << 48) | 30 };
    let child_mem = CellId { tenant: 9, id: (1u64 << 48) | 31 };

    let base = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        base_mem,
        Kind::Memory,
        0,
        400,
        1,
    ))
    .unwrap();

    // Build a sparse 1 MiB guest RAM image: page 0 non-zero, pages 1..200 all-zero holes,
    // page 200 non-zero ("t3-server pre-warmed heap").
    let mut ram = vec![0u8; 256 * 4096];
    ram[0..16].copy_from_slice(b"ARM64-KERNEL-PG0");
    ram[200 * 4096..200 * 4096 + 18].copy_from_slice(b"T3-SERVER-WARM-MEM");
    let meta = r#"{"arch":"arm64","pc":"0xffff800080010000","baseImage":"debian-t3:latest"}"#;

    let saved = block_on(base.save_kernel_snapshot(meta, &ram)).unwrap();
    assert_eq!(saved.ram_len, ram.len() as u64);
    assert_eq!(saved.ram_offset, 2 * 4096);

    let ver = block_on(base.make_version(None)).unwrap();
    block_on(base.share_version(ver.raw_id, true)).unwrap();
    block_on(base.close()).unwrap();

    // Fork the base memory snapshot for tenant 9 in O(1) and restore in a new browser tab.
    block_on(CladefsCell::<Direct, MemoryPartCache>::fork_version(
        &bucket, &gw_kms, base_mem, ver.raw_id, child_mem,
    ))
    .unwrap();

    let restored = block_on(CladefsCell::open_writable(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        child_mem,
        Kind::Memory,
        401,
        2,
    ))
    .unwrap();
    let loaded = block_on(restored.load_kernel_snapshot()).unwrap();
    assert_eq!(loaded.metadata_json, meta);
    assert_eq!(loaded.info, saved);

    let mut page0 = vec![0u8; 4096];
    let mut hole = vec![0xFFu8; 4096];
    let mut page200 = vec![0u8; 4096];
    block_on(async {
        restored.read_snapshot_ram(&loaded.info, 0, &mut page0).await.unwrap();
        restored.read_snapshot_ram(&loaded.info, 50 * 4096, &mut hole).await.unwrap();
        restored.read_snapshot_ram(&loaded.info, 200 * 4096, &mut page200).await.unwrap();
    });
    assert_eq!(&page0[..16], b"ARM64-KERNEL-PG0");
    assert!(hole.iter().all(|&b| b == 0));
    assert_eq!(&page200[..18], b"T3-SERVER-WARM-MEM");

    // Mutate child snapshot and verify parent snapshot remains untouched.
    ram[200 * 4096..200 * 4096 + 18].copy_from_slice(b"CHILD-TAB-MODIFIED");
    block_on(restored.save_kernel_snapshot(meta, &ram)).unwrap();
    block_on(restored.close()).unwrap();

    let parent_ro = block_on(CladefsCell::open_read_only(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        base_mem,
        Some(ver.raw_id),
        None,
    ))
    .unwrap();
    let parent_loaded = block_on(parent_ro.load_kernel_snapshot()).unwrap();
    let mut parent_p200 = vec![0u8; 4096];
    block_on(parent_ro.read_snapshot_ram(&parent_loaded.info, 200 * 4096, &mut parent_p200))
        .unwrap();
    assert_eq!(&parent_p200[..18], b"T3-SERVER-WARM-MEM");

    // Hostile header checks.
    assert!(decode_kernel_snapshot_header(&[0u8; 16]).is_err());
    assert!(decode_kernel_snapshot_header(&[0u8; 4096]).is_err());
}

#[test]
fn gateway_classify_key_and_inspect_head_enforce_immutability_and_bounds() {
    let cell = CellId { tenant: 7, id: (1u64 << 48) | 5 };
    let seg = classify_key(&layout::segment(cell, 3, 2));
    assert!(seg.immutable && seg.browser_readable && seg.browser_writable && seg.create_only);
    assert_eq!(seg.cell.as_deref(), Some(cell.to_string().as_str()));

    let ext = classify_key(&layout::extent(cell, 2, 3, ExtentId::new(cell.id, 42)));
    assert!(ext.immutable && ext.create_only && ext.browser_readable);

    let head_cls = classify_key(&layout::head(cell));
    assert!(
        !head_cls.immutable
            && head_cls.browser_readable
            && head_cls.browser_writable
            && !head_cls.create_only
    );

    let kek_cls = classify_key(&layout::kek(7));
    assert!(!kek_cls.browser_readable && !kek_cls.browser_writable);

    let gc_cls = classify_key(&layout::collector_lease(cell));
    assert!(!gc_cls.browser_readable && !gc_cls.browser_writable);

    let (bucket, _) = init_bucket();
    block_on(lifecycle::create(&*bucket, cell, 77)).unwrap();
    let raw_head = block_on(bucket.get(&layout::head(cell))).unwrap().bytes;
    let summary = inspect_head(cell, &raw_head).unwrap();
    assert_eq!(summary.cell, cell.to_string());
    assert_eq!(summary.epoch, "0");
    assert_eq!(summary.token, "0");
    assert!(!summary.deleted);

    // Ensure `PutMode::Create` rejects duplicate segment writes in SimBucket as in R2.
    let seg_key = layout::segment(cell, 0, 1);
    block_on(bucket.put(&seg_key, vec![1, 2, 3].into(), PutMode::Create)).unwrap();
    assert!(block_on(bucket.put(&seg_key, vec![4, 5, 6].into(), PutMode::Create)).is_err());
}
