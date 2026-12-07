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
use bucket_cell::gates;
use bucket_cell::keys::CachingKms;
use bucket_cell::layout::{self, CellId};
use bucket_cell::record::Made;
use bucket_cell::testing::{Direct, SimBucket, ratchet_at};
use bucket_cell::{Writer, identity, lifecycle};
use cladefs_wasm::{
    CladefsCell, GatewayBucketKms, MemoryPartCache, classify_key, decode_kernel_snapshot_header,
    inspect_head, validate_head_transition,
};
use extent_keys::kms::master::MasterKeys;
use futures::executor::block_on;
use std::sync::Arc;
use storage_device::ExtentId;

const MASTER_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A bucket formatted at storage 5 (bucket layout 38), the newest whose cells the browser client
/// writes: from 6 on, cells are of layout 39, which it refuses by name until board 16391
/// (`browser_client_refuses_layout_39_by_name`).
fn init_bucket() -> (Arc<Direct>, MasterKeys) {
    init_bucket_at(layout::STORAGE_SHARED_FAST_WAL)
}

/// A bucket formatted at `storage`: its gates object written first, then its identity and
/// registry, read by hosts gated there.
fn init_bucket_at(storage: u32) -> (Arc<Direct>, MasterKeys) {
    let bucket = Arc::new(Direct(SimBucket::new().with_ratchet(ratchet_at(storage))));
    let gates = gates::Gates { storage, removed_fxfs: gates::Gates::current().removed_fxfs };
    block_on(bucket.put(layout::FORMATS, gates.encode().into(), PutMode::Create)).unwrap();
    block_on(identity::format(&*bucket, &identity::Details::default())).unwrap();
    let master = MasterKeys::parse(MASTER_HEX, "test").unwrap();
    (bucket, master)
}

/// Board 16378: the browser client writes no states, so it makes no cell where its bucket's gate
/// is 6 (a cell of layout 39), takes none there (a take converts a cell of 38 to a record of 39),
/// takes no record of 39, and forks none's versions nor into one, each refused by name before
/// anything is written (board 16391 writes layout 39 here).
#[test]
fn browser_client_refuses_layout_39_by_name() {
    let (old, master) = init_bucket();
    let kms = GatewayBucketKms::new(old.clone(), master);
    let cache = || Arc::new(MemoryPartCache::new(16 << 20));
    let of_38 = CellId { tenant: 0, id: (1u64 << 48) | 30 };
    let made =
        CladefsCell::create_and_open(old.clone(), &kms, cache(), of_38, Kind::Disk, 4096, 1, 1);
    let made = block_on(made).unwrap();
    block_on(async {
        made.write(0, &[0x38u8; 4096]).await.unwrap();
        made.flush().await.unwrap();
    });
    let version = block_on(made.make_version(None)).unwrap().raw_id_u64();
    block_on(made.share_version(version, true)).unwrap();
    block_on(made.close()).unwrap();

    // The same objects, read by hosts of a bucket ratcheted to 6.
    let gates = gates::Gates { storage: 6, ..gates::Gates::current() };
    block_on(old.put(layout::FORMATS, gates.encode().into(), PutMode::Overwrite)).unwrap();
    let bucket = Arc::new(Direct(old.0.with_ratchet(ratchet_at(layout::STORAGE_EPOCH_STATES))));
    let master = MasterKeys::parse(MASTER_HEX, "test").unwrap();
    let kms = GatewayBucketKms::new(bucket.clone(), master);
    let refused = |result: Result<_, anyhow::Error>| {
        let message = result.err().expect("refused").to_string();
        assert!(
            message.contains("bucket layout 39") && message.contains("board 16391"),
            "{message}"
        );
    };
    let head_of = |cell| block_on(bucket.get(&layout::head(cell))).map(|object| object.bytes).ok();

    // The gateway, at the bucket's gate of 6, makes and takes no head of 38, but lets a writer that
    // took one before swap it, and judges an end (a fork given up, a deletion) as at 5.
    let at_5 = gates::Gates { storage: layout::STORAGE_SHARED_FAST_WAL, ..gates }.encode();
    let at_6 = gates.encode();
    let held = head_of(of_38).unwrap();
    let head = layout::Head::decode(of_38, &held).unwrap();
    let encoded = |head: &layout::Head| head.encode_for_storage(5).unwrap().1;
    let at = |formats: &[u8], cell, prev: Option<&[u8]>, next: &[u8]| {
        validate_head_transition(cell, Some(formats), prev, next).is_ok()
    };
    let birth =
        encoded(&layout::Head { kind: Some(Kind::Disk), ..layout::Head::of(Made::Root, 9) });
    let fresh = CellId { tenant: 0, id: (1u64 << 48) | 34 };
    assert_eq!(
        [&at_5, &at_6].map(|f| at(f.as_slice(), fresh, None, &birth)),
        [true, false],
        "made"
    );
    let swaps = head.swaps + 1;
    let taken = encoded(&layout::Head { epoch: head.epoch + 1, holder: 5, swaps, ..head.clone() });
    let taking = [&at_5, &at_6].map(|f| at(f.as_slice(), of_38, Some(held.as_slice()), &taken));
    assert_eq!(taking, [true, false], "taken");
    let swapped = encoded(&layout::Head { swaps, ..head.clone() });
    assert_eq!(
        [&at_5, &at_6].map(|f| at(f.as_slice(), of_38, Some(held.as_slice()), &swapped)),
        [true, true],
        "swap"
    );
    let ended = encoded(&layout::Head { epoch: layout::Head::FINAL, swaps, ..head.clone() });
    let ending = [&at_5, &at_6].map(|f| at(f.as_slice(), of_38, Some(held.as_slice()), &ended));
    assert_eq!(ending[0], ending[1], "ended");

    // Its cell of 38 is not taken: the take would convert it.
    let before = head_of(of_38);
    refused(
        block_on(CladefsCell::open_writable(
            bucket.clone(),
            &kms,
            cache(),
            of_38,
            Kind::Disk,
            2,
            2,
        ))
        .map(drop),
    );
    assert_eq!(head_of(of_38), before, "nothing taken");

    // No cell made, none left half made.
    let new = CellId { tenant: 0, id: (1u64 << 48) | 31 };
    refused(
        block_on(CladefsCell::create_and_open(
            bucket.clone(),
            &kms,
            cache(),
            new,
            Kind::Disk,
            4096,
            3,
            1,
        ))
        .map(drop),
    );
    assert_eq!(head_of(new), None, "no head made");

    // No fork into a cell of 39.
    let child = CellId { tenant: 0, id: (1u64 << 48) | 32 };
    refused(
        block_on(CladefsCell::<Direct, MemoryPartCache>::fork_version(
            &bucket, &kms, of_38, version, child,
        ))
        .map(drop),
    );
    assert_eq!(head_of(child), None, "no child made");

    // A record of 39, made by a host: neither inspected as a head, taken, nor forked from.
    let of_39 = CellId { tenant: 0, id: (1u64 << 48) | 33 };
    block_on(lifecycle::create(&*bucket, of_39, 4)).unwrap();
    let before = head_of(of_39);
    let inspected = inspect_head(of_39, before.as_deref().unwrap());
    refused(inspected.map(drop).map_err(anyhow::Error::from));
    let grandchild = CellId { tenant: 0, id: (1u64 << 48) | 35 };
    let forked = CladefsCell::<Direct, MemoryPartCache>::fork_version(
        &bucket, &kms, of_39, version, grandchild,
    );
    refused(block_on(forked).map(drop));
    assert_eq!(head_of(grandchild), None, "no child made");
    refused(
        block_on(CladefsCell::open_writable(
            bucket.clone(),
            &kms,
            cache(),
            of_39,
            Kind::Disk,
            4,
            4,
        ))
        .map(drop),
    );
    assert_eq!(head_of(of_39), before, "nothing taken");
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
    let ver_id = ver.raw_id_u64();
    block_on(base.share_version(ver_id, true)).unwrap();
    block_on(base.close()).unwrap();

    // 2. Open the base version read-only on a fresh cold cache (zero head writes) and verify bytes.
    let ro_cache = Arc::new(MemoryPartCache::new(16 << 20));
    let ro_base = block_on(CladefsCell::open_read_only(
        bucket.clone(),
        &gw_kms,
        ro_cache,
        base_cell,
        Some(ver_id),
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
        &bucket, &gw_kms, base_cell, ver_id, fork_cell,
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
    let ver_id = ver.raw_id_u64();
    block_on(base.share_version(ver_id, true)).unwrap();
    block_on(base.close()).unwrap();

    // Fork the base memory snapshot for tenant 9 in O(1) and restore in a new browser tab.
    block_on(CladefsCell::<Direct, MemoryPartCache>::fork_version(
        &bucket, &gw_kms, base_mem, ver_id, child_mem,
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
    assert_eq!(loaded.info.format_version, saved.format_version);
    assert_eq!(loaded.info.metadata_bytes, saved.metadata_bytes);
    assert_eq!(loaded.info.metadata_crc32c, saved.metadata_crc32c);
    assert_eq!(loaded.info.ram_offset, saved.ram_offset);
    assert_eq!(loaded.info.ram_len, saved.ram_len);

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
        Some(ver_id),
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
    let seg = classify_key(&layout::flat::segment(cell, 3, 2));
    assert!(seg.immutable && seg.browser_readable && seg.browser_writable && seg.create_only);
    assert_eq!(seg.cell.as_deref(), Some(cell.to_string().as_str()));

    let ext = classify_key(&layout::flat::extent(cell, 2, 3, ExtentId::new(cell.id, 42)));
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
    let seg_key = layout::flat::segment(cell, 0, 1);
    block_on(bucket.put(&seg_key, vec![1, 2, 3].into(), PutMode::Create)).unwrap();
    assert!(block_on(bucket.put(&seg_key, vec![4, 5, 6].into(), PutMode::Create)).is_err());
}

#[test]
fn review_514_regression_checks_fast_wal_default_tenant_fork_lifecycle_and_device_contracts() {
    use cladefs_wasm::{PartCache as _, verify_head_kek};
    use storage_device::{Device as _, WriteFlags, WriteOptions};

    let (bucket, master) = init_bucket();
    let gw_kms = GatewayBucketKms::new(bucket.clone(), master);

    // 1. Default-tenant fork succeeds WITHOUT explicit `shared: true` (#3273).
    let default_base = CellId { tenant: layout::DEFAULT_TENANT, id: (1u64 << 48) | 50 };
    let tenant_fork = CellId { tenant: 42, id: (1u64 << 48) | 51 };
    let base = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        default_base,
        Kind::Disk,
        64 * 1024,
        10,
        1,
    ))
    .unwrap();
    block_on(async {
        base.write(0, &vec![0xABu8; 4096]).await.unwrap();
        base.flush().await.unwrap();
    });
    let ver = block_on(base.make_version(None)).unwrap();
    // Note: intentionally NOT calling `base.share_version(..., true)`.
    block_on(base.close()).unwrap();

    block_on(CladefsCell::<Direct, MemoryPartCache>::fork_version(
        &bucket,
        &gw_kms,
        default_base,
        ver.raw_id_u64(),
        tenant_fork,
    ))
    .unwrap();

    // 2. Active Linux fast WAL refuses browser takeover BEFORE mutating head (#3253).
    let wal_cell = CellId { tenant: 42, id: (1u64 << 48) | 52 };
    let c = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        wal_cell,
        Kind::Disk,
        64 * 1024,
        20,
        1,
    ))
    .unwrap();
    block_on(c.close()).unwrap();
    // Simulate Linux activating a fast WAL on `wal_cell`'s head.
    let mut head_val = block_on(bucket_cell::head::get(&*bucket, wal_cell)).unwrap().unwrap();
    let orig_epoch = head_val.epoch;
    head_val.fast_wal = Some(layout::FastWal {
        fsync: layout::Fsync::FastWal,
        active: Some(layout::ActiveWal {
            epoch: orig_epoch,
            bucket: "s3://zonal-wal-bucket".into(),
            shared: None,
        }),
    });
    let (_, raw_wal_head) = head_val.encode_for_storage(4).unwrap();
    block_on(bucket.put(&layout::head(wal_cell), raw_wal_head.into(), PutMode::Overwrite)).unwrap();

    assert!(
        block_on(CladefsCell::open_writable(
            bucket.clone(),
            &gw_kms,
            Arc::new(MemoryPartCache::new(16 << 20)),
            wal_cell,
            Kind::Disk,
            21,
            2,
        ))
        .is_err(),
        "active Linux fast WAL must block browser takeover"
    );
    let head_after = block_on(bucket_cell::head::get(&*bucket, wal_cell)).unwrap().unwrap();
    assert_eq!(head_after.epoch, orig_epoch, "head must remain untouched after fast-WAL refusal");

    // 3. Read-only open rejects deleted and shredded cells before unwrapping keys (#3287).
    let del_cell = CellId { tenant: 42, id: (1u64 << 48) | 53 };
    let dc = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        del_cell,
        Kind::Disk,
        64 * 1024,
        30,
        1,
    ))
    .unwrap();
    block_on(dc.close()).unwrap();
    let mut del_head = block_on(bucket_cell::head::get(&*bucket, del_cell)).unwrap().unwrap();
    del_head.epoch = bucket_cell::layout::Head::FINAL;
    del_head.token = u64::MAX;
    del_head.versions.clear();
    let (_, raw_del) = del_head.encode_for_storage(4).unwrap();
    block_on(bucket.put(&layout::head(del_cell), raw_del.into(), PutMode::Overwrite)).unwrap();
    assert!(
        block_on(CladefsCell::open_read_only(
            bucket.clone(),
            &gw_kms,
            Arc::new(MemoryPartCache::new(16 << 20)),
            del_cell,
            None,
            None,
        ))
        .is_err(),
        "deleted cell must not open read-only"
    );

    // 4. BucketExtentDevice rejects rewriting sealed extents and honors PRE_BARRIER (#3267),
    //    and rejects tampered cached parts via frame authentication (#3258).
    let dev_cell = CellId { tenant: 42, id: (1u64 << 48) | 54 };
    let cache = Arc::new(MemoryPartCache::new(16 << 20));
    let opened = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &gw_kms,
        cache.clone(),
        dev_cell,
        Kind::Disk,
        64 * 1024,
        40,
        1,
    ))
    .unwrap();
    let dev = opened.device();
    let ext1 = ExtentId::new(dev_cell.id, 1000);
    let ext2 = ExtentId::new(dev_cell.id, 1001);
    block_on(async {
        dev.write_slices_with_opts(ext1, 0, &[&[0x11u8; 4096]], WriteOptions::default())
            .await
            .unwrap();
        // PRE_BARRIER seals ext1 so further writes to ext1 are rejected!
        dev.write_slices_with_opts(
            ext2,
            0,
            &[&[0x22u8; 4096]],
            WriteOptions { flags: WriteFlags::PRE_BARRIER, ..WriteOptions::default() },
        )
        .await
        .unwrap();
        assert!(
            dev.write_slices_with_opts(ext1, 0, &[&[0x33u8; 4096]], WriteOptions::default())
                .await
                .is_err(),
            "PRE_BARRIER must seal prior open extents against rewrite"
        );
        dev.flush().await.unwrap();
        // Committed extent ext2 must also reject rewrite!
        assert!(
            dev.write_slices_with_opts(ext2, 0, &[&[0x44u8; 4096]], WriteOptions::default())
                .await
                .is_err(),
            "committed extent must reject rewrite"
        );
        // Tamper the cached sealed part in MemoryPartCache -> read must NOT return tampered bytes!
        let seg_key = dev.state_snapshot().extents.get(&ext2).unwrap().key.to_string();
        cache.put_part(&seg_key, 0, vec![0xDEu8; 4096]).await;
        let mut buf = dev.allocate_buffer(4096).await;
        dev.read(ext2, 0, buf.as_mut()).await.unwrap();
        assert_eq!(
            buf.as_slice(),
            &[0x22u8; 4096],
            "tampered cache part must fail auth & re-fetch"
        );
    });
    block_on(opened.close()).unwrap();

    // 5. Gateway verify_head_kek and validate_head_transition checks (#3249, #3251, #3336, #3339).
    let raw_head = block_on(bucket.get(&layout::head(dev_cell))).unwrap().bytes;
    let decoded_head = bucket_cell::layout::Head::decode(dev_cell, &raw_head).unwrap();
    let real_kek = &decoded_head.keks[0].wrapped.0;
    let ok_check = verify_head_kek(dev_cell, &raw_head, real_kek, None).unwrap();
    assert!(ok_check.present && !ok_check.deleted && !ok_check.shredded);
    let bad_check = verify_head_kek(dev_cell, &raw_head, b"wrong-wrapped-kek", None).unwrap();
    assert!(!bad_check.present);
    // Reject regressed token transition.
    let formats_bytes = block_on(bucket.get(layout::FORMATS)).unwrap().bytes;
    let mut regressed = decoded_head.clone();
    regressed.token = 0;
    let (_, regressed_raw) = regressed.encode_for_storage(4).unwrap();
    assert!(
        validate_head_transition(dev_cell, Some(&formats_bytes), Some(&raw_head), &regressed_raw)
            .is_err()
    );

    // 6. Unaligned create_and_open fails up front without leaving a head behind (#3291).
    let bad_cell = CellId { tenant: 42, id: (1u64 << 48) | 55 };
    assert!(
        block_on(CladefsCell::create_and_open(
            bucket.clone(),
            &gw_kms,
            Arc::new(MemoryPartCache::new(16 << 20)),
            bad_cell,
            Kind::Disk,
            1234, // not 4096-aligned!
            50,
            1,
        ))
        .is_err()
    );
    assert!(block_on(bucket_cell::head::get(&*bucket, bad_cell)).unwrap().is_none());
}

/// Board 16166: `make_version` and `share_version` must never swallow a fenced or ambiguous head
/// swap; they must return the error and latch `is_fenced()` / `is_failed()` just like
/// `seal_and_upload`.
#[test]
fn make_version_and_share_version_fail_and_latch_on_fenced_head_swap() {
    use bucket_cell::bucket::{
        ByteRange, Error as BucketError, Listing, Meta, Object, Page, Refusal, Version,
    };
    use bytes::Bytes;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::sync::Mutex;

    struct FaultyHeadBucket {
        inner: Arc<Direct>,
        head_key: String,
        head_put_faults: Mutex<VecDeque<Option<BucketError>>>,
    }

    impl FaultyHeadBucket {
        fn new(inner: Arc<Direct>, cell: CellId) -> Self {
            Self {
                inner,
                head_key: layout::head(cell),
                head_put_faults: Mutex::new(VecDeque::new()),
            }
        }

        fn enqueue(&self, faults: impl IntoIterator<Item = Option<BucketError>>) {
            self.head_put_faults.lock().unwrap().extend(faults);
        }
    }

    impl Bucket for FaultyHeadBucket {
        fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
            self.inner.get(key)
        }
        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
            self.inner.get_range(key, range)
        }
        fn head(&self, key: &str) -> impl Future<Output = Result<Meta, BucketError>> + Send {
            self.inner.head(key)
        }
        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<Meta>, BucketError>> + Send {
            self.inner.list(prefix)
        }
        fn list_delimited(
            &self,
            prefix: &str,
            page: Page<'_>,
        ) -> impl Future<Output = Result<Listing, BucketError>> + Send {
            self.inner.list_delimited(prefix, page)
        }
        fn put(
            &self,
            key: &str,
            bytes: Bytes,
            mode: PutMode,
        ) -> impl Future<Output = Result<Version, BucketError>> + Send {
            let fault = if key == self.head_key {
                self.head_put_faults.lock().unwrap().pop_front().flatten()
            } else {
                None
            };
            let inner = Arc::clone(&self.inner);
            let key = key.to_string();
            async move {
                if let Some(err) = fault {
                    return Err(err);
                }
                inner.put(&key, bytes, mode).await
            }
        }
        fn delete(&self, key: &str) -> impl Future<Output = Result<(), BucketError>> + Send {
            self.inner.delete(key)
        }
        fn now(&self) -> u64 {
            self.inner.now()
        }
        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
    }

    // 1. Real two-writer fencing directly on `share_version` (writer1's head is stolen between
    //    `make_version` and `share_version`).
    let (bucket, _) = init_bucket();
    let gw_kms =
        GatewayBucketKms::new(bucket.clone(), MasterKeys::parse(MASTER_HEX, "test").unwrap());
    let cell = CellId { tenant: 42, id: (1u64 << 48) | 16166 };

    let writer1 = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell,
        Kind::Disk,
        64 * 1024,
        10,
        1,
    ))
    .unwrap();
    block_on(async {
        writer1.write(0, &vec![0x55u8; 4096]).await.unwrap();
        writer1.flush().await.unwrap();
    });
    let v1 = block_on(writer1.make_version(None)).unwrap();
    assert!(!writer1.device().is_fenced());
    assert!(!writer1.device().is_failed());

    let _writer2 = block_on(CladefsCell::open_writable(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell,
        Kind::Disk,
        20,
        2,
    ))
    .unwrap();
    let share_err = block_on(writer1.share_version(v1.raw_id_u64(), true)).unwrap_err();
    assert_eq!(
        share_err.to_string(),
        bucket_cell::Error::Fenced.to_string(),
        "expected Fenced, got {share_err:?}"
    );
    assert!(writer1.device().is_fenced(), "fenced share_version must latch is_fenced()");

    // 2. Specifically exercise `make_version`'s SECOND `head::swap` (checkpoint advance after
    //    `seal_and_upload` succeeds): fencing there must return `Error::Fenced` and latch
    //    `is_fenced()` instead of silently swallowing the error.
    let cell2 = CellId { tenant: 42, id: (1u64 << 48) | 16167 };
    let faulty = Arc::new(FaultyHeadBucket::new(bucket.clone(), cell2));
    let faulty_kms =
        GatewayBucketKms::new(faulty.clone(), MasterKeys::parse(MASTER_HEX, "test").unwrap());
    let w_ckpt_fenced = block_on(CladefsCell::create_and_open(
        faulty.clone(),
        &faulty_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell2,
        Kind::Disk,
        64 * 1024,
        30,
        1,
    ))
    .unwrap();
    block_on(async {
        w_ckpt_fenced.write(0, &vec![0x66u8; 4096]).await.unwrap();
        w_ckpt_fenced.flush().await.unwrap();
    });
    // First head put (seal_and_upload) succeeds; second head put (checkpoint advance) fails with
    // Precondition -> Error::Fenced.
    faulty.enqueue([None, Some(BucketError::Precondition)]);
    let err = block_on(w_ckpt_fenced.make_version(None)).unwrap_err();
    assert_eq!(
        err.to_string(),
        bucket_cell::Error::Fenced.to_string(),
        "expected Fenced, got {err:?}"
    );
    assert!(
        w_ckpt_fenced.device().is_fenced(),
        "fenced checkpoint head::swap in make_version must latch is_fenced()"
    );

    // 3. Non-Fenced error on `make_version`'s checkpoint `head::swap` AND on `share_version`'s
    //    `head::swap` must fail and latch `is_failed()`.
    let cell3 = CellId { tenant: 42, id: (1u64 << 48) | 16168 };
    let faulty3 = Arc::new(FaultyHeadBucket::new(bucket.clone(), cell3));
    let faulty3_kms =
        GatewayBucketKms::new(faulty3.clone(), MasterKeys::parse(MASTER_HEX, "test").unwrap());
    let w_ckpt_failed = block_on(CladefsCell::create_and_open(
        faulty3.clone(),
        &faulty3_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell3,
        Kind::Disk,
        64 * 1024,
        40,
        1,
    ))
    .unwrap();
    block_on(async {
        w_ckpt_failed.write(0, &vec![0x77u8; 4096]).await.unwrap();
        w_ckpt_failed.flush().await.unwrap();
    });
    faulty3.enqueue([None, Some(BucketError::Refused(Refusal::Denied))]);
    assert!(block_on(w_ckpt_failed.make_version(None)).is_err());
    assert!(
        w_ckpt_failed.device().is_failed(),
        "non-Fenced checkpoint head::swap error in make_version must latch is_failed()"
    );

    let cell4 = CellId { tenant: 42, id: (1u64 << 48) | 16169 };
    let faulty4 = Arc::new(FaultyHeadBucket::new(bucket.clone(), cell4));
    let faulty4_kms =
        GatewayBucketKms::new(faulty4.clone(), MasterKeys::parse(MASTER_HEX, "test").unwrap());
    let w_share_failed = block_on(CladefsCell::create_and_open(
        faulty4.clone(),
        &faulty4_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell4,
        Kind::Disk,
        64 * 1024,
        50,
        1,
    ))
    .unwrap();
    block_on(async {
        w_share_failed.write(0, &vec![0x88u8; 4096]).await.unwrap();
        w_share_failed.flush().await.unwrap();
    });
    let v4 = block_on(w_share_failed.make_version(None)).unwrap();
    faulty4.enqueue([Some(BucketError::Refused(Refusal::Denied))]);
    assert!(block_on(w_share_failed.share_version(v4.raw_id_u64(), true)).is_err());
    assert!(
        w_share_failed.device().is_failed(),
        "non-Fenced head::swap error in share_version must latch is_failed()"
    );
}

/// Board 16167: `validate_head_transition` must refuse dropping or rewriting existing DEKs,
/// inherited DEKs, existing KEKs, or mutating `owner`, while still allowing appending a rotated
/// DEK generation and abandoning a `Made::Forking` head.
#[test]
fn validate_head_transition_protects_owner_deks_and_inherited_deks() {
    use bucket_cell::keys::{Dek, InheritedDek};
    use bucket_cell::layout::{Head, Origin};
    use bucket_cell::record::Made;
    use cladefs_wasm::validate_head_transition;

    // cladefs: at storage 5 (layout 38), whose heads the browser client makes and swaps: from 6
    // on it makes no cell (board 16391), and a record's CAS keeps its keys as a head's swap does
    // (doc-33, Readers: "each record CAS as today").
    let (bucket, master) = init_bucket();
    let kms = GatewayBucketKms::new(bucket.clone(), master);
    let parent_cell = CellId { tenant: 42, id: (1u64 << 48) | 16167 };
    let child_cell = CellId { tenant: 42, id: (1u64 << 48) | 16168 };
    let formats_bytes = block_on(bucket.get(layout::FORMATS)).unwrap().bytes;

    // Create a keyed parent cell and fork a keyed child cell so `child_head` has `owner`, `keks`,
    // `deks`, and `inherited`.
    let parent = block_on(CladefsCell::create_and_open(
        bucket.clone(),
        &kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        parent_cell,
        Kind::Disk,
        64 * 1024,
        10,
        1,
    ))
    .unwrap();
    block_on(async {
        parent.write(0, &vec![0x55u8; 4096]).await.unwrap();
        parent.flush().await.unwrap();
    });
    let parent_ver = block_on(parent.make_version(None)).unwrap();
    block_on(CladefsCell::<Direct, MemoryPartCache>::fork_version(
        &bucket,
        &kms,
        parent_cell,
        parent_ver.raw_id_u64(),
        child_cell,
    ))
    .unwrap();
    let child = block_on(CladefsCell::open_writable(
        bucket.clone(),
        &kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        child_cell,
        Kind::Disk,
        20,
        1,
    ))
    .unwrap();
    block_on(child.close()).unwrap();
    block_on(parent.close()).unwrap();

    let prev_raw = block_on(bucket.get(&layout::head(child_cell))).unwrap().bytes;
    let prev = Head::decode(child_cell, &prev_raw).unwrap();
    assert!(!prev.keks.is_empty() && !prev.deks.is_empty() && !prev.inherited.is_empty());

    let encode = |h: &Head| h.encode_for_storage(4).unwrap().1;
    let next_base = || {
        let mut h = prev.clone();
        h.epoch += 1;
        h.swaps += 1;
        h.holder = 99;
        h.token += 1;
        h
    };

    // 1. Mutating `owner` is refused.
    let mut bad_owner = next_base();
    bad_owner.owner = prev.owner.wrapping_add(1);
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&bad_owner),
        )
        .is_err(),
        "mutating owner must be refused"
    );

    // 2. Dropping an existing DEK is refused.
    let mut dropped_dek = next_base();
    dropped_dek.deks.clear();
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&dropped_dek),
        )
        .is_err(),
        "dropping existing DEKs must be refused"
    );

    // 3. Rewriting an existing DEK's wrapped bytes or KEK generation is refused.
    let mut rewritten_dek = next_base();
    rewritten_dek.deks[0].wrapped.0[0] ^= 0xff;
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&rewritten_dek),
        )
        .is_err(),
        "rewriting an existing DEK must be refused"
    );

    // 4. Appending a rotated DEK generation referencing an existing KEK stays allowed.
    let mut rotated_dek = next_base();
    rotated_dek.deks.push(Dek {
        generation: prev.deks.last().unwrap().generation + 1,
        kek: prev.keks[0].generation,
        wrapped: prev.deks[0].wrapped.clone(),
    });
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&rotated_dek),
        )
        .is_ok(),
        "appending a rotated DEK generation must stay allowed"
    );

    // 5. Appending a DEK with non-increasing generation or unknown KEK generation is refused.
    let mut bad_dek_gen = next_base();
    bad_dek_gen.deks.push(prev.deks[0].clone());
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&bad_dek_gen),
        )
        .is_err(),
        "duplicate DEK generation must be refused"
    );
    let mut bad_dek_kek = next_base();
    bad_dek_kek.deks.push(Dek {
        generation: prev.deks.last().unwrap().generation + 1,
        kek: prev.keks[0].generation + 99,
        wrapped: prev.deks[0].wrapped.clone(),
    });
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&bad_dek_kek),
        )
        .is_err(),
        "DEK referencing unknown KEK generation must be refused"
    );

    // 6. Dropping or rewriting an inherited DEK is refused.
    let mut dropped_inh = next_base();
    dropped_inh.inherited.clear();
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&dropped_inh),
        )
        .is_err(),
        "dropping inherited DEKs must be refused"
    );
    let mut rewritten_inh = next_base();
    rewritten_inh.inherited[0].dek.wrapped.0[0] ^= 0xff;
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&rewritten_inh),
        )
        .is_err(),
        "rewriting an inherited DEK must be refused"
    );
    let mut injected_inh = next_base();
    injected_inh.inherited.push(InheritedDek {
        cell: CellId { tenant: 42, id: 999 },
        dek: Dek {
            generation: 1,
            kek: prev.keks[0].generation,
            wrapped: prev.deks[0].wrapped.clone(),
        },
    });
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&injected_inh),
        )
        .is_err(),
        "injecting extra inherited DEKs after initial keying must be refused"
    );

    // 7. Rewriting an existing KEK's generation is refused.
    let mut rewritten_kek = next_base();
    rewritten_kek.keks[0].generation += 1;
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&rewritten_kek),
        )
        .is_err(),
        "rewriting an existing KEK generation must be refused"
    );

    // 8. Abandoning a `Made::Forking` head may clear `deks` and `inherited`, but still cannot
    //    mutate `owner`.
    let mut forking_prev = prev.clone();
    forking_prev.made = Made::Forking {
        origin: Origin { parent: parent_cell, at: 0, epoch: 1 },
        version: parent_ver.raw_id_u64(),
    };
    let forking_prev_raw = encode(&forking_prev);
    let mut abandoned = forking_prev.clone();
    abandoned.epoch = Head::FINAL;
    abandoned.deks.clear();
    abandoned.inherited.clear();
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&forking_prev_raw),
            &encode(&abandoned),
        )
        .is_ok(),
        "abandoning a Forking head with cleared DEKs/inherited must stay allowed"
    );
    let mut abandoned_bad_owner = abandoned;
    abandoned_bad_owner.owner = forking_prev.owner.wrapping_add(1);
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&forking_prev_raw),
            &encode(&abandoned_bad_owner),
        )
        .is_err(),
        "abandoning a Forking head must still refuse owner mutation"
    );

    // 9. Review 652 #4078: duplicate KEK generation numbers must be refused on both head creation
    //    and head updates (even if the original KEK record is also retained).
    let mut create_dup_kek = prev.clone();
    create_dup_kek.epoch = 0;
    create_dup_kek.swaps = 0;
    create_dup_kek.end = 0;
    create_dup_kek.runs.clear();
    create_dup_kek.made = Made::Root;
    create_dup_kek.inherited.clear();
    let mut shadow_kek = create_dup_kek.keks[0].clone();
    shadow_kek.wrapped.0[0] ^= 0x55;
    create_dup_kek.keks.insert(0, shadow_kek.clone());
    assert!(
        validate_head_transition(child_cell, Some(&formats_bytes), None, &encode(&create_dup_kek))
            .is_err(),
        "head creation with duplicate KEK generation must be refused"
    );
    let mut update_dup_kek = next_base();
    update_dup_kek.keks.insert(0, shadow_kek);
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&update_dup_kek),
        )
        .is_err(),
        "head update prepending duplicate KEK generation must be refused"
    );

    // 10. Review 652 #4083: an unordered legacy head with DEK generations `[3, 1]` must reject
    //     appending generation `3` or `2` and only allow generations strictly greater than `3`.
    let mut unordered_prev = prev.clone();
    unordered_prev.deks = vec![
        Dek { generation: 3, kek: prev.keks[0].generation, wrapped: prev.deks[0].wrapped.clone() },
        Dek { generation: 1, kek: prev.keks[0].generation, wrapped: prev.deks[0].wrapped.clone() },
    ];
    let unordered_prev_raw = encode(&unordered_prev);
    let mut dup_max_dek = unordered_prev.clone();
    dup_max_dek.epoch += 1;
    dup_max_dek.swaps += 1;
    dup_max_dek.holder = 99;
    dup_max_dek.token += 1;
    dup_max_dek.deks.push(Dek {
        generation: 3,
        kek: prev.keks[0].generation,
        wrapped: prev.deks[0].wrapped.clone(),
    });
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&unordered_prev_raw),
            &encode(&dup_max_dek),
        )
        .is_err(),
        "appending generation 3 after [3, 1] must be refused"
    );
    let mut ok_after_unordered = unordered_prev.clone();
    ok_after_unordered.epoch += 1;
    ok_after_unordered.swaps += 1;
    ok_after_unordered.holder = 99;
    ok_after_unordered.token += 1;
    ok_after_unordered.deks.push(Dek {
        generation: 4,
        kek: prev.keks[0].generation,
        wrapped: prev.deks[0].wrapped.clone(),
    });
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&unordered_prev_raw),
            &encode(&ok_after_unordered),
        )
        .is_ok(),
        "appending generation 4 after [3, 1] must be allowed"
    );

    // 11. Board 16260 (review 652 #4082): refuse jumping straight to `u32::MAX` (or creating an
    //     initial head at `u32::MAX`) and refuse adding another DEK/KEK once `u32::MAX` is stored.
    let mut jump_max_dek = next_base();
    jump_max_dek.deks.push(Dek {
        generation: u32::MAX,
        kek: prev.keks[0].generation,
        wrapped: prev.deks[0].wrapped.clone(),
    });
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&prev_raw),
            &encode(&jump_max_dek),
        )
        .is_err(),
        "jumping DEK generation directly to u32::MAX must be refused"
    );
    let mut create_max_dek = prev.clone();
    create_max_dek.epoch = 0;
    create_max_dek.swaps = 0;
    create_max_dek.end = 0;
    create_max_dek.runs.clear();
    create_max_dek.made = Made::Root;
    create_max_dek.inherited.clear();
    create_max_dek.deks[0].generation = u32::MAX;
    assert!(
        validate_head_transition(child_cell, Some(&formats_bytes), None, &encode(&create_max_dek),)
            .is_err(),
        "initial head creation with DEK generation u32::MAX must be refused"
    );
    let mut exhausted_prev = prev.clone();
    exhausted_prev.deks.push(Dek {
        generation: u32::MAX,
        kek: prev.keks[0].generation,
        wrapped: prev.deks[0].wrapped.clone(),
    });
    let exhausted_prev_raw = encode(&exhausted_prev);
    let mut after_exhausted = exhausted_prev.clone();
    after_exhausted.swaps += 1;
    after_exhausted.deks.push(Dek {
        generation: u32::MAX,
        kek: prev.keks[0].generation,
        wrapped: prev.deks[0].wrapped.clone(),
    });
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            Some(&exhausted_prev_raw),
            &encode(&after_exhausted),
        )
        .is_err(),
        "adding any DEK after u32::MAX must be refused"
    );

    // 12. Review 678 #4266: new heads must start their own KEKs and DEKs at 1 and increment
    //     sequentially (cannot start at `u32::MAX - 1` or skip from 1 to 3).
    let mut near_max_create = create_max_dek.clone();
    near_max_create.deks[0].generation = u32::MAX - 1;
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            None,
            &encode(&near_max_create),
        )
        .is_err(),
        "initial head creation starting DEK at u32::MAX - 1 must be refused"
    );
    let mut near_max_kek_create = create_max_dek;
    near_max_kek_create.keks[0].generation = u32::MAX - 1;
    near_max_kek_create.deks[0].generation = 1;
    near_max_kek_create.deks[0].kek = u32::MAX - 1;
    assert!(
        validate_head_transition(
            child_cell,
            Some(&formats_bytes),
            None,
            &encode(&near_max_kek_create),
        )
        .is_err(),
        "initial head creation starting KEK at u32::MAX - 1 must be refused"
    );
    let mut gap_create = prev.clone();
    gap_create.epoch = 0;
    gap_create.swaps = 0;
    gap_create.end = 0;
    gap_create.runs.clear();
    gap_create.made = Made::Root;
    gap_create.inherited.clear();
    gap_create.deks.push(Dek {
        generation: 3,
        kek: gap_create.keks[0].generation,
        wrapped: gap_create.deks[0].wrapped.clone(),
    });
    assert!(
        validate_head_transition(child_cell, Some(&formats_bytes), None, &encode(&gap_create))
            .is_err(),
        "initial head creation skipping DEK generation 1 -> 3 must be refused"
    );
}

/// Board 16406: latest read-only open (`CladefsCell::open_read_only(..., None, ...)`) of a
/// layout-39 cell must walk segments acknowledged by GET past the newest epoch state's `end`
/// instead of returning the stale disk image at `head.end`.
#[test]
fn board_16406_read_only_open_walks_layout_39_segments_acknowledged_by_get() {
    use bucket_cell::batch::{Commit, SegmentBuilder};
    use storage_device::Device as _;

    // 1. Create a valid `Kind::Disk` cell on layout 38 and write initial data, then upgrade the
    //    bucket's storage ratchet to layout 39 (`STORAGE_EPOCH_STATES`).
    let (old, master) = init_bucket();
    let gw_kms_38 = GatewayBucketKms::new(old.clone(), master);
    let cell = CellId { tenant: 0, id: (1u64 << 48) | 16406 };
    let initial = block_on(CladefsCell::create_and_open(
        old.clone(),
        &gw_kms_38,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell,
        Kind::Disk,
        64 * 4096,
        1,
        1,
    ))
    .unwrap();
    block_on(async {
        initial.write(0, &[0x11u8; 4096]).await.unwrap();
        initial.flush().await.unwrap();
        initial.close().await.unwrap();
    });

    let gates = gates::Gates { storage: layout::STORAGE_EPOCH_STATES, ..gates::Gates::current() };
    block_on(old.put(layout::FORMATS, gates.encode().into(), PutMode::Overwrite)).unwrap();
    let bucket = Arc::new(Direct(old.0.with_ratchet(ratchet_at(layout::STORAGE_EPOCH_STATES))));
    let native_master = MasterKeys::parse(MASTER_HEX, "native-16406").unwrap();
    let native_kms = CachingKms::new(Arc::new(BucketKms::new(bucket.clone(), native_master)));
    let gw_kms =
        GatewayBucketKms::new(bucket.clone(), MasterKeys::parse(MASTER_HEX, "gw").unwrap());

    // 2. Native writer opens the cell on layout 39 (writing state 0), then uploads and
    //    acknowledges a new segment via GET-only (no new state written: `head.end` stays before
    //    the acknowledged segment!).
    let writer =
        block_on(Writer::open_under(bucket.clone(), cell, (700, 10), &native_kms)).unwrap();
    let head_before = block_on(bucket_cell::head::get(&*bucket, cell)).unwrap().unwrap();
    let new_ext = ExtentId { cell: cell.id, sequence: 9_999 };
    let payload = vec![0x42u8; 4096];
    let seg = writer
        .add_segment(
            SegmentBuilder::from(Commit {
                tag: 1,
                extents: vec![(new_ext, payload.clone())],
                ..Default::default()
            })
            .close(&mut writer.chain())
            .frame_as(writer.keys().encrypting(), writer.framing()),
        )
        .unwrap();
    block_on(writer.upload(seg)).unwrap();
    let acked = block_on(writer.acknowledge()).unwrap();
    assert_eq!(acked, Some(seg));

    // Confirm the bucket's newest state `end` did NOT advance past `seg` (GET-only ack).
    let head_after = block_on(bucket_cell::head::get(&*bucket, cell)).unwrap().unwrap();
    assert_eq!(
        head_after.end, head_before.end,
        "layout-39 ordinary commit must acknowledge via GET without writing a new epoch state"
    );
    assert!(seg >= head_after.end);

    // 3. Browser latest read-only open must walk past `head.end` and observe `new_ext` + bytes.
    let ro = block_on(CladefsCell::open_read_only(
        bucket.clone(),
        &gw_kms,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell,
        None,
        None,
    ))
    .unwrap();
    assert!(
        ro.device().state_snapshot().extents.contains_key(&new_ext),
        "board 16406: open_read_only must recover extents acknowledged by GET past head.end"
    );
    let mut got = block_on(ro.device().allocate_buffer(4096));
    block_on(ro.device().read(new_ext, 0, got.as_mut())).unwrap();
    assert_eq!(got.as_slice(), payload.as_slice());

    // 4. Review 859 finding 5030: if a segment disappears mid-recovery and the cell's record
    //    is removed before `recover_under_from` restarts via `states::view`, `open_read_only`
    //    must fail with `NoCell` instead of constructing a readable device from `head == None`.
    struct VanishOnFooterRead {
        inner: Arc<Direct>,
        cell: CellId,
        vanished: std::sync::atomic::AtomicBool,
    }
    impl Bucket for VanishOnFooterRead {
        async fn get(
            &self,
            key: &str,
        ) -> Result<bucket_cell::bucket::Object, bucket_cell::bucket::Error> {
            self.inner.get(key).await
        }
        async fn get_range(
            &self,
            key: &str,
            range: bucket_cell::bucket::ByteRange,
        ) -> Result<Vec<u8>, bucket_cell::bucket::Error> {
            if key.contains("segments/")
                && !self.vanished.swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                self.inner.delete(&layout::head(self.cell)).await?;
                return Err(bucket_cell::bucket::Error::NotFound);
            }
            self.inner.get_range(key, range).await
        }
        async fn head(
            &self,
            key: &str,
        ) -> Result<bucket_cell::bucket::Meta, bucket_cell::bucket::Error> {
            self.inner.head(key).await
        }
        async fn put(
            &self,
            key: &str,
            body: bucket_cell::Bytes,
            mode: PutMode,
        ) -> Result<bucket_cell::bucket::Version, bucket_cell::bucket::Error> {
            self.inner.put(key, body, mode).await
        }
        async fn delete(&self, key: &str) -> Result<(), bucket_cell::bucket::Error> {
            self.inner.delete(key).await
        }
        async fn list(
            &self,
            prefix: &str,
        ) -> Result<Vec<bucket_cell::bucket::Meta>, bucket_cell::bucket::Error> {
            self.inner.list(prefix).await
        }
        async fn list_delimited(
            &self,
            prefix: &str,
            page: bucket_cell::bucket::Page<'_>,
        ) -> Result<bucket_cell::bucket::Listing, bucket_cell::bucket::Error> {
            self.inner.list_delimited(prefix, page).await
        }
        fn now(&self) -> u64 {
            self.inner.now()
        }
        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
    }
    let vanishing = Arc::new(VanishOnFooterRead {
        inner: bucket.clone(),
        cell,
        vanished: std::sync::atomic::AtomicBool::new(false),
    });
    let gw_kms_vanishing =
        GatewayBucketKms::new(vanishing.clone(), MasterKeys::parse(MASTER_HEX, "gw").unwrap());
    let err = match block_on(CladefsCell::open_read_only(
        vanishing.clone(),
        &gw_kms_vanishing,
        Arc::new(MemoryPartCache::new(16 << 20)),
        cell,
        None,
        None,
    )) {
        Ok(_) => panic!("open_read_only must fail when cell record disappears before restart"),
        Err(err) => err,
    };
    assert!(
        vanishing.vanished.load(std::sync::atomic::Ordering::Acquire),
        "test must exercise the mid-recovery footer disappearance + restart path"
    );
    assert!(
        err.to_string().contains("no such cell"),
        "expected NoCell error when record disappears before restart, got: {err:#}"
    );
}
