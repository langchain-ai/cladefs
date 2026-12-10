// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-crypto + `bucket_cell/wasm-client` side of the cross-backend interop test (compiled
//! WITHOUT `aws-lc-rs` or `bucket_cell/full`; review 514 #3290).

mod dir_bucket;

use bucket_cell::bucket::{Bucket as _, PutMode};
use bucket_cell::cell::Kind;
use bucket_cell::layout::{self, CellId};
use bytes::Bytes;
use cladefs_wasm::{CladefsCell, GatewayBucketKms, MemoryPartCache};
use extent_keys::kms::master::MasterKeys;
use futures::executor::block_on;
use std::path::PathBuf;
use std::sync::Arc;

const MASTER_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const BASE_CELL: CellId = CellId { tenant: 0, id: (1u64 << 48) | 10 };
const FORK_CELL: CellId = CellId { tenant: 7, id: (1u64 << 48) | 11 };

fn main() {
    let mut args = std::env::args().skip(1);
    let step = args.next().expect("usage: pure_interop_bin <step1|step3> <bucket_dir>");
    let dir = PathBuf::from(args.next().expect("missing bucket_dir"));
    let bucket = Arc::new(dir_bucket::interop_bucket(dir.clone()));
    let master = MasterKeys::parse(MASTER_HEX, "pure").unwrap();
    let kms = GatewayBucketKms::new(bucket.clone(), master);

    match step.as_str() {
        "step1" => {
            // Write real `formats` object at the gates both sides run at.
            block_on(bucket.put(
                layout::FORMATS,
                Bytes::from(dir_bucket::interop_gates().encode()),
                PutMode::Overwrite,
            ))
            .unwrap();

            // Create Kind::Disk base cell with pure-Rust AES-GCM/KW/HKDF + wasm-client.
            let base = block_on(CladefsCell::create_and_open(
                bucket.clone(),
                &kms,
                Arc::new(MemoryPartCache::new(16 << 20)),
                BASE_CELL,
                Kind::Disk,
                512 * 1024,
                101,
                1,
            ))
            .unwrap();

            let pure_sector0 = vec![0x5Au8; 8192];
            let pure_sector_hi = vec![0xC3u8; 8192];
            block_on(async {
                base.write(0, &pure_sector0).await.unwrap();
                base.write(64 * 4096, &pure_sector_hi).await.unwrap();
                base.flush().await.unwrap();
            });
            let ver = block_on(base.make_version(None)).unwrap();
            block_on(base.share_version(ver.raw_id_u64(), true)).unwrap();
            block_on(base.close()).unwrap();

            // Persist version ID so native_side can fork/verify it.
            std::fs::write(dir.join("base_version_id.txt"), ver.raw_id).unwrap();
        }
        "step3" => {
            // Native aws-lc-rs + bucket_cell/full forked BASE_CELL -> FORK_CELL and wrote native
            // encrypted data into FORK_CELL. Now pure-crypto + wasm-client takes over FORK_CELL!
            let cell = block_on(CladefsCell::open_writable(
                bucket.clone(),
                &kms,
                Arc::new(MemoryPartCache::new(16 << 20)),
                FORK_CELL,
                Kind::Disk,
                202,
                50,
            ))
            .unwrap();

            // Verify ancestor data (written by pure_side) AND native writes (written by aws-lc-rs
            // native_side) both decrypt cleanly through wasm-client RingView!
            let mut got_base_hi = vec![0u8; 8192];
            let mut got_native = vec![0u8; 4096];
            block_on(async {
                cell.read(64 * 4096, &mut got_base_hi).await.unwrap();
                cell.read(4096, &mut got_native).await.unwrap();
            });
            assert_eq!(got_base_hi, vec![0xC3u8; 8192], "inherited base bytes must match");
            assert_eq!(
                got_native,
                vec![0x77u8; 4096],
                "native aws-lc-rs writes must decrypt cleanly"
            );

            // Browser pure-crypto writes new data, commits, and cuts a checkpointed version.
            let browser_delta = vec![0x3Eu8; 4096];
            block_on(async {
                cell.write(2 * 4096, &browser_delta).await.unwrap();
                cell.flush().await.unwrap();
                let v = cell.make_version(None).await.unwrap();
                std::fs::write(dir.join("fork_version_id.txt"), v.raw_id).unwrap();
                cell.close().await.unwrap();
            });
        }
        other => panic!("unknown step {other}"),
    }
}
