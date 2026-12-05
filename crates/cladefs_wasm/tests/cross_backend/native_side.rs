// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Native `aws-lc-rs` + `bucket_cell/full` side of the cross-backend interop test (compiled with
//! native `BucketKms`, `CachingKms`, `Writer`, and `aws-lc-rs` crypto; review 514 #3290).

mod dir_bucket;

use bucket_cell::bucket::BucketFuture;
use bucket_cell::bucket_kms::BucketKms;
use bucket_cell::cell::Kind;
use bucket_cell::keys::{CachingKms, CellKeys};
use bucket_cell::layout::{self, CellId, Origin};
use bucket_cell::{Error, Writer, checkpoint, gates, head, lifecycle, recovery};
use cladefs_wasm::{CladefsCell, KmsBridge, MemoryPartCache};
use dir_bucket::DirBucket;
use extent_frame::segment::writer_of;
use extent_keys::kms::Kms as _;
use extent_keys::kms::master::MasterKeys;
use extent_keys::{Secret, Wrapped};
use futures::executor::block_on;
use std::path::PathBuf;
use std::sync::Arc;

const MASTER_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const BASE_CELL: CellId = CellId { tenant: 0, id: (1u64 << 48) | 10 };
const FORK_CELL: CellId = CellId { tenant: 7, id: (1u64 << 48) | 11 };

struct NativeKmsAdapter(Arc<BucketKms<DirBucket>>);

impl KmsBridge for NativeKmsAdapter {
    fn wrap_kek<'a>(
        &'a self,
        cell: CellId,
        key: &'a Secret,
    ) -> BucketFuture<'a, Result<Wrapped, Error>> {
        Box::pin(async move {
            self.0.wrap(cell.tenant, key).await.map_err(|e| Error::Kms(e.to_string()))
        })
    }

    fn unwrap_kek<'a>(
        &'a self,
        cell: CellId,
        wrapped: &'a Wrapped,
    ) -> BucketFuture<'a, Result<Secret, Error>> {
        Box::pin(async move {
            self.0.unwrap(cell.tenant, wrapped).await.map_err(|e| Error::Kms(e.to_string()))
        })
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let step = args.next().expect("usage: native_interop_bin <step2|step4> <bucket_dir>");
    let dir = PathBuf::from(args.next().expect("missing bucket_dir"));
    let bucket = Arc::new(DirBucket::open(dir.clone(), gates::Ratchet::current()));
    let master = MasterKeys::parse(MASTER_HEX, "native").unwrap();
    let bkms = Arc::new(BucketKms::new(bucket.clone(), master));
    let kms = CachingKms::new(bkms.clone());
    let kms_bridge = NativeKmsAdapter(bkms.clone());

    match step.as_str() {
        "step2" => {
            let ver_id: u64 = std::fs::read_to_string(dir.join("base_version_id.txt"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();

            // 1. Recover pure_side's BASE_CELL using native aws-lc-rs BucketKms + bucket_cell/full!
            let base_head = block_on(head::get(&*bucket, BASE_CELL)).unwrap().expect("base head");
            assert_eq!(base_head.kind, Some(Kind::Disk));
            let base_ver = base_head.version(ver_id).copied().expect("base version");
            let base_keys = CellKeys::of(BASE_CELL, &base_head, kms.clone());
            let base_ring =
                block_on(bucket_cell::keys::ring(&*bucket, &base_keys, BASE_CELL, &base_head, false))
                    .unwrap();
            let recovered =
                block_on(recovery::recover_version(&*bucket, BASE_CELL, base_ver.at, &base_ring))
                    .unwrap();
            assert!(recovered.state.root.is_some(), "native recovery must see pure_side root");

            // Also verify pure_side's written checkpoint decodes cleanly under aws-lc-rs!
            let ckpt_key = layout::checkpoint(BASE_CELL, base_ver.at, base_ver.epoch);
            let ckpt_obj = block_on(bucket_cell::bucket::get(&*bucket, &ckpt_key))
                .unwrap()
                .expect("pure_side checkpoint");
            let ckpt_state =
                checkpoint::decode_under(&ckpt_obj.bytes, &base_ring.of(BASE_CELL.id)).unwrap();
            assert_eq!(ckpt_state.through, Some(base_ver.at));

            // 2. Native bucket_cell::lifecycle forks BASE_CELL -> FORK_CELL using native aws-lc-rs
            //    BucketKms + keys::inherit, then writes native aws-lc-rs encrypted data!
            let origin = Origin { parent: BASE_CELL, at: base_ver.at, epoch: base_ver.epoch };
            let (keks, deks, inherited) = {
                let kek_secret = Secret::random();
                let wrapped = block_on(bkms.wrap(FORK_CELL.tenant, &kek_secret)).unwrap();
                let kek = bucket_cell::keys::Kek { generation: 1, wrapped };
                let own_dek = Secret::random();
                let dek = bucket_cell::keys::wrap_dek((&kek_secret, 1), FORK_CELL, 1, &own_dek);
                let inh = bucket_cell::keys::inherit(&base_ring, FORK_CELL, (&kek_secret, 1));
                (vec![kek], vec![dek], inh)
            };
            block_on(lifecycle::create_fork_head(
                &*bucket, origin, ver_id, FORK_CELL, 501, Kind::Disk, keks, deks, inherited,
            ))
            .unwrap();

            // Verify native Writer::open_under opens the fork cleanly.
            let _native_writer =
                block_on(Writer::open_under(bucket.clone(), FORK_CELL, (300, 15), &kms)).unwrap();

            // Write native aws-lc-rs encrypted blocks into FORK_CELL.
            let cell = block_on(CladefsCell::open_writable(
                bucket.clone(),
                &kms_bridge,
                Arc::new(MemoryPartCache::new(16 << 20)),
                FORK_CELL,
                Kind::Disk,
                301,
                20,
            ))
            .unwrap();
            let mut got0 = vec![0u8; 8192];
            block_on(cell.read(0, &mut got0)).unwrap();
            assert_eq!(got0, vec![0x5Au8; 8192], "native aws-lc-rs must read pure_side data");
            block_on(async {
                cell.write(4096, &vec![0x77u8; 4096]).await.unwrap();
                cell.flush().await.unwrap();
                cell.close().await.unwrap();
            });
        }
        "step4" => {
            let fork_ver_id: u64 = std::fs::read_to_string(dir.join("fork_version_id.txt"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();

            // Verify pure_side's takeover, commit tag epoch (#3275), checkpoint, and written bytes
            // under native aws-lc-rs + bucket_cell/full!
            let fork_head = block_on(head::get(&*bucket, FORK_CELL)).unwrap().expect("fork head");
            assert_eq!(fork_head.token, 50);
            let fork_ver = fork_head.version(fork_ver_id).copied().expect("fork version");

            let fork_keys = CellKeys::of(FORK_CELL, &fork_head, kms.clone());
            let fork_ring =
                block_on(bucket_cell::keys::ring(&*bucket, &fork_keys, FORK_CELL, &fork_head, false))
                    .unwrap();
            let ckpt_key = layout::checkpoint(FORK_CELL, fork_ver.at, fork_ver.epoch);
            let ckpt_obj = block_on(bucket_cell::bucket::get(&*bucket, &ckpt_key))
                .unwrap()
                .expect("pure_side fork checkpoint");
            let ckpt_state =
                checkpoint::decode_under(&ckpt_obj.bytes, &fork_ring.of(FORK_CELL.id)).unwrap();
            assert_eq!(ckpt_state.through, Some(fork_ver.at));
            let last_commit = ckpt_state.last_commit.expect("pure_side commit tag");
            assert_eq!(
                writer_of(last_commit),
                fork_head.epoch,
                "pure_side commit tag must carry pure_side writer epoch (#3275)"
            );

            // Native Writer::open_under must take over cleanly from pure_side!
            let writer =
                block_on(Writer::open_under(bucket.clone(), FORK_CELL, (302, 55), &kms)).unwrap();
            assert!(writer.state().root.is_some());

            // Verify all three layers of data decrypt cleanly under aws-lc-rs!
            let ro = block_on(CladefsCell::open_read_only(
                bucket.clone(),
                &kms_bridge,
                Arc::new(MemoryPartCache::new(16 << 20)),
                FORK_CELL,
                None,
                None,
            ))
            .unwrap();
            let mut p0 = vec![0u8; 4096];
            let mut p1 = vec![0u8; 4096];
            let mut p2 = vec![0u8; 4096];
            let mut phi = vec![0u8; 8192];
            block_on(async {
                ro.read(0, &mut p0).await.unwrap();
                ro.read(4096, &mut p1).await.unwrap();
                ro.read(2 * 4096, &mut p2).await.unwrap();
                ro.read(64 * 4096, &mut phi).await.unwrap();
                ro.close().await.unwrap();
            });
            assert_eq!(p0, vec![0x5Au8; 4096], "base layer intact");
            assert_eq!(p1, vec![0x77u8; 4096], "native aws-lc-rs layer intact");
            assert_eq!(p2, vec![0x3Eu8; 4096], "pure-crypto browser takeover layer intact");
            assert_eq!(phi, vec![0xC3u8; 8192], "inherited base high sector intact");
        }
        other => panic!("unknown step {other}"),
    }
}
