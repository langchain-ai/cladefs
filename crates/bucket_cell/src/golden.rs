// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the bucket layout's golden corpus (doc-28, board 10038): every frozen version of every
//! bucket object kind and the key grammar is read by every later build. Framed envelopes are tested
//! in `formats/extent-frame/`; here each object's versioned payload (and the key grammar) is pinned
//! alongside `formats::TypeFingerprint` of every serde type.

use crate::cell::Kind as CellKind;
use crate::checkpoint;
use crate::evidence::{self, Unit};
use crate::identity::{self, Details, Entry, Identity, Registry};
use crate::keys::{Dek, InheritedDek, Kek};
use crate::layout::{
    self, ActiveWal, CellId, Configuration, Contents, Continued, EpochState, FORMAT, FastWal,
    Footer, Fsync, Head, Keys as _, Kind, Location, Member, Mirror, NewVersion, Origin, Paths,
    Record, Reference, Replication, Retired, Version, Wish,
};
use crate::objectid::BlockTaker;
use crate::passed::{CollectorLease, Passed, Sum, Usage};
use crate::record::Made;
use crate::recovery::{Begun, State};
use extent_device::ExtentId;
use extent_frame::spent::Spent;
use extent_frame::table::{self, Appendix, Block, TableFooter};
use extent_keys::Wrapped;
use formats::TypeFingerprint;
use formats::golden::Family as _;
use std::collections::BTreeMap;

const CELL: CellId = CellId { tenant: 0x2f, id: (3 << 48) | 7 };
const PARENT: CellId = CellId { tenant: 0x2f, id: (1 << 48) | 5 };
const CHILD: CellId = CellId { tenant: 0x3a, id: (2 << 48) | 9 };
/// Deterministic RFC 9562 UUIDv7 pinned in `formats/bucket-layout/40/`.
const GOLDEN_WAL_UUID: [u8; 16] = [
    0x01, 0x95, 0xa3, 0xb2, 0xc4, 0xd5, 0x7a, 0xbc, 0x91, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

#[test]
fn every_frozen_version_is_read() {
    formats::golden::check::<BucketLayout>(env!("CARGO_MANIFEST_DIR"));
}

/// Checks format 31 heads decode into format 32 heads, preserving `Ordered` and `Replicated` and
/// mapping the removed `v31::Fsync::Local` to `Fsync::Ordered` (doc-28).
#[test]
fn v31_heads_convert_to_current_and_map_local_to_ordered() {
    let cases = formats::golden::cases(FORMAT, env!("CARGO_MANIFEST_DIR"), 31);
    for (name, bytes) in cases {
        match name.as_str() {
            "head-root" => {
                assert_eq!(Head::decode(CELL, &bytes).unwrap(), Head { format: 31, ..head_root() });
            }
            "head-forking" => {
                assert_eq!(
                    Head::decode(CELL, &bytes).unwrap(),
                    Head { format: 31, ..head_forking() }
                );
            }
            "head-clone" => {
                assert_eq!(
                    Head::decode(CELL, &bytes).unwrap(),
                    Head { format: 31, ..head_clone() }
                );
            }
            _ => {}
        }
    }

    for (v31_fsync, expected) in [
        (layout::v31::Fsync::Ordered, Fsync::Ordered),
        (layout::v31::Fsync::Local, Fsync::Ordered),
        (layout::v31::Fsync::Replicated, Fsync::Replicated),
    ] {
        let old = layout::v31::Head {
            format: 31,
            owner: 0x42,
            replication: Some(layout::v31::Replication {
                wish: layout::v31::Wish { f: 1, fsync: v31_fsync },
                configuration: None,
            }),
            ..layout::v31::Head::default()
        };
        let bytes = layout::encode(&old);
        let decoded = Head::decode(CELL, &bytes).unwrap();
        assert_eq!(decoded.format, 31);
        assert_eq!(
            decoded.replication,
            Some(Replication { wish: Wish { f: 1, fsync: expected }, configuration: None })
        );
        assert_eq!(decoded.fast_wal, None);
    }
}

/// Checks format 32, 33, and 34 heads decode into format 35+ heads with `fast_wal: None` while
/// preserving their on-disk `format` version (doc-28, doc-29, board 15048).
#[test]
fn v32_through_v34_heads_convert_to_current_with_no_fast_wal() {
    for version in [32, 33, 34] {
        let cases = formats::golden::cases(FORMAT, env!("CARGO_MANIFEST_DIR"), version);
        for (name, bytes) in cases {
            match name.as_str() {
                "head-root" => {
                    assert_eq!(
                        Head::decode(CELL, &bytes).unwrap(),
                        Head { format: version, ..head_root() }
                    );
                }
                "head-forking" => {
                    assert_eq!(
                        Head::decode(CELL, &bytes).unwrap(),
                        Head { format: version, ..head_forking() }
                    );
                }
                "head-clone" => {
                    assert_eq!(
                        Head::decode(CELL, &bytes).unwrap(),
                        Head { format: version, ..head_clone() }
                    );
                }
                _ => {}
            }
        }
    }
}

/// Checks v31..=v33 mirror markers (which stored only `format`) decode as v34 `MirrorState::Marked`
/// (board 9498).
#[test]
fn v31_v32_v33_mirrors_decode_as_marked() {
    for old_format in [31, 32, 33] {
        let bytes = layout::encode(&layout::v33::Mirror { format: old_format });
        let decoded = Mirror::decode(&bytes).unwrap();
        assert_eq!(decoded, Mirror::NOW);
        assert!(decoded.is_marked());
    }
}

/// Checks every versioned bucket object kind refuses versions outside [`FORMAT`] and trailing bytes
/// (doc-28, board 10038).
#[test]
fn every_object_kind_refuses_other_versions_and_trailing_bytes() {
    for (name, bytes) in BucketLayout::write() {
        if name == "keys" || name == "evidence-units" {
            continue;
        }
        // Trailing byte refused.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(
            BucketLayout::read_as(name, &trailing, None).is_err(),
            "{name}: trailing byte was accepted"
        );
        // Older and newer versions refused before decoding the rest.
        for wrong in [FORMAT.oldest - 1, FORMAT.current + 1] {
            let mut changed = bytes.clone();
            changed[..4].copy_from_slice(&wrong.to_le_bytes());
            let err = BucketLayout::read_as(name, &changed, None)
                .expect_err(&format!("{name}: version {wrong} was accepted"));
            assert!(
                err.contains(&format!("bucket layout version {wrong}")),
                "{name}: unexpected refusal for version {wrong}: {err}"
            );
        }
    }
}

struct BucketLayout;

fn head_root() -> Head {
    Head {
        format: FORMAT.current,
        owner: 0x1234_5678,
        made: Made::Root,
        kind: Some(CellKind::RemovedFxfs),
        keks: vec![Kek { generation: 1, wrapped: Wrapped(vec![1, 2, 3, 4]) }],
        shredded: false,
        deks: vec![Dek { generation: 1, kek: 1, wrapped: Wrapped(vec![5, 6, 7, 8]) }],
        inherited: vec![InheritedDek {
            cell: PARENT,
            dek: Dek { generation: 2, kek: 1, wrapped: Wrapped(vec![9, 10]) },
        }],
        epoch: 4,
        holder: 0x99,
        token: 12,
        end: 5,
        swaps: 7,
        runs: vec![(0, 1), (3, 4)],
        checkpoint: Some((3, 4)),
        versions: vec![Version { id: 0xab, at: 3, epoch: 4, shared: true }],
        replication: Some(Replication {
            wish: Wish { f: 1, fsync: Fsync::Replicated },
            configuration: Some(Configuration {
                number: 2,
                epoch: 4,
                f: 1,
                members: vec![
                    Member { address: "10.0.0.1:9000".into(), incarnation: 101 },
                    Member { address: "10.0.0.2:9000".into(), incarnation: 202 },
                ],
            }),
        }),
        fast_wal: None,
        promoting: None,
        ..Head::default()
    }
}

fn head_fast_wal() -> Head {
    Head {
        format: FORMAT.current,
        owner: 0x7777,
        made: Made::Root,
        kind: Some(CellKind::RemovedFxfs),
        epoch: 3,
        holder: 0x55,
        token: 4,
        end: 2,
        swaps: 5,
        runs: vec![(0, 1), (1, 3)],
        fast_wal: Some(FastWal {
            fsync: Fsync::FastWal,
            active: Some(ActiveWal {
                epoch: 3,
                bucket: "s3://cladefs-wal--use1-az4--x-s3".into(),
                shared: None,
            }),
        }),
        ..Head::default()
    }
}

fn head_promoting() -> Head {
    let origin = Origin { parent: PARENT, at: 11, epoch: 2 };
    Head {
        format: FORMAT.current,
        owner: 0x8888,
        made: Made::Clone(origin),
        kind: Some(CellKind::RemovedFxfs),
        promoting: Some(0xfeed_face_0001),
        ..Head::default()
    }
}

fn head_forking() -> Head {
    let origin = Origin { parent: PARENT, at: 11, epoch: 2 };
    Head {
        format: FORMAT.current,
        owner: 0x55,
        made: Made::Forking { origin, version: 0xcd },
        kind: Some(CellKind::Sqlite),
        ..Head::default()
    }
}

fn head_clone() -> Head {
    let origin = Origin { parent: PARENT, at: 11, epoch: 2 };
    Head {
        format: FORMAT.current,
        owner: 0x66,
        made: Made::Clone(origin),
        kind: Some(CellKind::Memory),
        shredded: true,
        epoch: Head::FINAL,
        token: u64::MAX,
        ..Head::default()
    }
}

/// Checks format 36 heads convert to format 37 heads cleanly, rejects v31..=v36 heads carrying a
/// `Kind::Disk` wire discriminant, and enforces `Head::encode_for_storage` gating for `storage`
/// versions 1, 2, and 3 (doc-28).
#[test]
fn v36_heads_convert_and_disk_kind_is_gated_until_storage_v3() {
    let cases = formats::golden::cases(FORMAT, env!("CARGO_MANIFEST_DIR"), 36);
    for (name, bytes) in cases {
        if matches!(
            name.as_str(),
            "head-root" | "head-forking" | "head-clone" | "head-fast-wal" | "head-promoting"
        ) {
            let decoded = Head::decode(CELL, &bytes).unwrap();
            assert_eq!(decoded.format, 36, "{name}");
        }
    }

    // Tampering a v37 `Kind::Disk` head's leading format down to v36 (or v35) must be rejected by
    // `Head::decode` because `KindV1` has only 3 variants (`Fxfs`, `Sqlite`, `Memory`).
    let disk_head = head_disk();
    for older in [35u32, 36u32] {
        let mut forged = layout::encode(&layout::v38::Head::try_of(&disk_head).unwrap());
        forged[..4].copy_from_slice(&older.to_le_bytes());
        assert!(
            matches!(Head::decode(CELL, &forged), Err(crate::Error::Corrupt(_))),
            "v{older} head carrying Kind::Disk discriminant must be rejected"
        );
    }

    // `encode_for_storage`: storage=1 writes v35, storage=2 writes v36, both refuse `Kind::Disk`
    // with `FormatGated { needed: 3 }`; storage=3 writes v37 with `Kind::Disk`.
    let fxfs_head = head_root();
    let (fmt1, bytes1) = fxfs_head.encode_for_storage(1).unwrap();
    assert_eq!(fmt1, layout::FORMAT_STORAGE_V1);
    assert_eq!(Head::decode(CELL, &bytes1).unwrap().format, layout::FORMAT_STORAGE_V1);

    let (fmt2, bytes2) = fxfs_head.encode_for_storage(2).unwrap();
    assert_eq!(fmt2, layout::FORMAT_STORAGE_V2);
    assert_eq!(Head::decode(CELL, &bytes2).unwrap().format, layout::FORMAT_STORAGE_V2);

    for gated in [1u32, 2u32] {
        assert!(
            matches!(
                disk_head.encode_for_storage(gated),
                Err(crate::Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_DISK_KIND,
                    gated: g,
                }) if g == gated
            ),
            "storage={gated} must refuse Kind::Disk"
        );
    }

    let (fmt3, bytes3) = disk_head.encode_for_storage(layout::STORAGE_DISK_KIND).unwrap();
    assert_eq!(fmt3, layout::FORMAT_STORAGE_V3);
    assert_eq!(
        Head::decode(CELL, &bytes3).unwrap(),
        Head { format: layout::FORMAT_STORAGE_V3, ..disk_head }
    );
}

fn head_shared_fast_wal() -> Head {
    Head {
        format: FORMAT.current,
        owner: 0x99,
        made: Made::Root,
        kind: Some(CellKind::Disk),
        epoch: 4,
        holder: 0x55,
        token: 5,
        end: 2,
        swaps: 6,
        runs: vec![(0, 1), (1, 4)],
        fast_wal: Some(FastWal {
            fsync: Fsync::FastWal,
            active: Some(ActiveWal {
                epoch: 4,
                bucket: "s3://cladefs-wal--use1-az4--x-s3".into(),
                shared: Some(layout::SharedWal {
                    host_incarnation: 0x42,
                    stream_epoch: 3,
                    start_seg: 7,
                    key: None,
                }),
            }),
        }),
        ..Head::default()
    }
}

/// A state of 39 naming a stream of `fast wal` v3 (doc-33, board 16189): its key K wrapped under
/// the cell's DEK.
fn head_keyed_shared_fast_wal() -> Head {
    let mut head = head_shared_fast_wal();
    let active = head.fast_wal.as_mut().and_then(|fw| fw.active.as_mut()).expect("its WAL");
    let shared = active.shared.as_mut().expect("its stream");
    let wrapped = std::array::from_fn(|at| u8::try_from(at).expect("40 bytes") ^ 0xa5);
    shared.key = Some(layout::SharedWalKey { dek_generation: 2, wrapped });
    head
}

/// A stream of `fast wal` v3 names a key, which only 39 holds: 38's writers refuse it rather than
/// drop it (doc-33, board 16189).
#[test]
fn a_keyed_stream_is_gated_until_storage_v6() {
    let keyed = head_keyed_shared_fast_wal();
    assert!(layout::v38::Head::try_of(&keyed).is_none());
    assert!(matches!(
        keyed.encode_for_storage(layout::STORAGE_SHARED_FAST_WAL),
        Err(crate::Error::FormatGated { needed: layout::STORAGE_EPOCH_STATES, .. })
    ));
    let state = EpochState::of(&keyed, 4, 1);
    let decoded = EpochState::decode(CELL, 4, 1, &state.encode()).unwrap();
    assert_eq!(decoded.fast_wal, keyed.fast_wal);
}

/// Checks format 37 heads convert cleanly into format 38 heads (`shared: None`), enforces
/// `Head::encode_for_storage` gating for `ActiveWal::shared` until `storage` v5, and rejects
/// illegal `SharedWal` coordinate combinations at decode.
#[test]
fn v37_heads_convert_and_shared_fast_wal_is_gated_until_storage_v5() {
    let cases = formats::golden::cases(FORMAT, env!("CARGO_MANIFEST_DIR"), 37);
    for (name, bytes) in cases {
        if name.starts_with("head-") {
            let decoded = Head::decode(CELL, &bytes).unwrap();
            assert_eq!(decoded.format, 37, "{name}");
            if let Some(active) = decoded.fast_wal.and_then(|fw| fw.active) {
                assert_eq!(active.shared, None, "{name}");
            }
        }
    }

    let shared_head = head_shared_fast_wal();
    // Tampering a v38 shared-WAL head's format version down to v37 must fail decode.
    let mut forged = layout::encode(&layout::v38::Head::try_of(&shared_head).unwrap());
    forged[..4].copy_from_slice(&37u32.to_le_bytes());
    assert!(matches!(Head::decode(CELL, &forged), Err(crate::Error::Corrupt(_))));

    // storage 1..=4 refuse `ActiveWal::shared`; storage=5 writes v38 cleanly.
    for gated in 1u32..layout::STORAGE_SHARED_FAST_WAL {
        assert!(
            matches!(
                shared_head.encode_for_storage(gated),
                Err(crate::Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_SHARED_FAST_WAL,
                    gated: g,
                }) if g == gated
            ),
            "storage={gated} must refuse ActiveWal::shared"
        );
    }
    let (fmt5, bytes5) = shared_head.encode_for_storage(layout::STORAGE_SHARED_FAST_WAL).unwrap();
    assert_eq!(fmt5, layout::FORMAT_STORAGE_V5);
    assert_eq!(Head::decode(CELL, &bytes5).unwrap(), Head { format: 38, ..shared_head.clone() });

    // Illegal SharedWal coordinates must be rejected at decode.
    for bad in [
        layout::SharedWal { host_incarnation: 0, stream_epoch: 1, start_seg: 0, key: None },
        layout::SharedWal { host_incarnation: 1, stream_epoch: 0, start_seg: 0, key: None },
        layout::SharedWal { host_incarnation: 1, stream_epoch: 1, start_seg: u64::MAX, key: None },
    ] {
        let mut h = shared_head.clone();
        h.fast_wal.as_mut().unwrap().active.as_mut().unwrap().shared = Some(bad);
        let raw = layout::encode(&layout::v38::Head::try_of(&h).unwrap());
        assert!(
            matches!(Head::decode(CELL, &raw), Err(crate::Error::Corrupt(_))),
            "illegal shared WAL {bad:?} must be refused"
        );
    }
}

/// A record of 39 a claim converted a 38 head into: its progress kept whole as its legacy, its
/// epochs from the claim's under their own paths (doc-33, Keys).
fn head_legacy() -> Head {
    let head = head_root();
    let legacy = Some(EpochState::of(&head, 4, 0));
    Head { epoch: 5, holder: 0x9a, legacy, paths: Paths { from: 5 }, ..head }
}

/// The record of a cell made at the Fast WAL level (board 16425), as its maker creates it, in its
/// zonal made record too: claimed at epoch 1, opened there, naming the level it was made at.
fn head_made() -> Head {
    Head { epoch: 1, opened: Some(1), level: Some(Fsync::FastWal), ..head_root() }
}

/// Format 40 (board 16717): a cell created at `Fsync::Wal` with an attached POSIX WAL UUIDv7.
fn head_wal() -> Head {
    Head {
        epoch: 1,
        opened: Some(1),
        level: Some(Fsync::Wal),
        wal: Some(GOLDEN_WAL_UUID),
        ..head_root()
    }
}

/// Format 40 (board 16717): a pre-existing cell (`level: None`) with an attached POSIX WAL UUIDv7.
fn head_wal_attached() -> Head {
    Head { opened: Some(1), level: None, wal: Some(GOLDEN_WAL_UUID), ..head_root() }
}

/// Format 40 (board 16717): a cell created at `Fsync::Wal` after cold uploads caught up and
/// detached its POSIX WAL (`wal: None`).
fn head_wal_clear() -> Head {
    Head { epoch: 1, opened: Some(1), level: Some(Fsync::Wal), wal: None, ..head_root() }
}

/// Checks format 39 records and states convert cleanly to format 40 (`wal: None`), while storage
/// v6 writes frozen format 39 and refuses `Record::wal` / `Fsync::Wal` until storage v7.
#[test]
fn v39_records_convert_and_wal_is_gated_until_storage_v7() {
    let cases = formats::golden::cases(FORMAT, env!("CARGO_MANIFEST_DIR"), 39);
    for (name, bytes) in cases {
        if name.starts_with("head-") {
            let decoded = Record::decode(CELL, &bytes).unwrap();
            assert_eq!(decoded.format, 39, "{name}");
            assert_eq!(decoded.wal, None, "{name}");
        } else if name.starts_with("state-") {
            let raw: layout::v39::EpochState = layout::decode(&bytes).unwrap();
            let decoded = EpochState::decode(CELL, raw.epoch, raw.n, &bytes).unwrap();
            assert_eq!(decoded.format, 39, "{name}");
        }
    }

    let wal_rec = Record::of(&Head { paths: Paths::NEW, ..head_wal() });
    assert!(matches!(
        wal_rec.encode_for_storage(layout::STORAGE_EPOCH_STATES),
        Err(crate::Error::FormatGated {
            family: "storage",
            needed: layout::STORAGE_WAL,
            gated: layout::STORAGE_EPOCH_STATES,
        })
    ));
    let plain = Record::of(&Head { paths: Paths::NEW, opened: Some(1), ..head_root() });
    let (fmt6, bytes6) = plain.encode_for_storage(layout::STORAGE_EPOCH_STATES).unwrap();
    assert_eq!(fmt6, layout::FORMAT_STORAGE_V6);
    assert_eq!(Record::decode(CELL, &bytes6).unwrap().format, 39);
    let (fmt7, bytes7) = wal_rec.encode_for_storage(layout::STORAGE_WAL).unwrap();
    assert_eq!(fmt7, 40);
    let decoded7 = Record::decode(CELL, &bytes7).unwrap();
    assert_eq!(decoded7.format, 40);
    assert_eq!(decoded7.level, Some(Fsync::Wal));
    assert_eq!(decoded7.wal, Some(GOLDEN_WAL_UUID));
}

/// Checks format 40 records and states remain readable at format 41, storage v7 still writes
/// format 40, and expiring GC `ReaderPin` creation is gated until storage v8 (board 16957).
#[test]
fn v40_records_convert_and_reader_pins_are_gated_until_storage_v8() {
    let cases = formats::golden::cases(FORMAT, env!("CARGO_MANIFEST_DIR"), 40);
    for (name, bytes) in cases {
        if name.starts_with("head-") {
            let decoded = Record::decode(CELL, &bytes).unwrap();
            assert_eq!(decoded.format, 40, "{name}");
        } else if name.starts_with("state-") {
            let raw: EpochState = layout::decode(&bytes).unwrap();
            let decoded = EpochState::decode(CELL, raw.epoch, raw.n, &bytes).unwrap();
            assert_eq!(decoded.format, 40, "{name}");
        }
    }

    let wal_rec = Record::of(&Head { paths: Paths::NEW, ..head_wal() });
    let (fmt7, bytes7) = wal_rec.encode_for_storage(layout::STORAGE_WAL).unwrap();
    assert_eq!(fmt7, layout::FORMAT_STORAGE_V7);
    assert_eq!(Record::decode(CELL, &bytes7).unwrap().format, 40);
    let (fmt8, bytes8) = wal_rec.encode_for_storage(layout::STORAGE_READER_PINS).unwrap();
    assert_eq!(fmt8, 41);
    assert_eq!(Record::decode(CELL, &bytes8).unwrap().format, 41);

    futures::executor::block_on(async {
        let base = crate::testing::SimBucket::new();
        let v7 = crate::testing::Direct(
            base.with_ratchet(crate::testing::ratchet_at(layout::STORAGE_WAL)),
        );
        let err = crate::reader_pin::ReaderPin::acquire(&v7, CELL, 0)
            .await
            .expect_err("storage v7 must refuse ReaderPin::acquire");
        assert!(
            matches!(
                err,
                crate::Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_READER_PINS,
                    gated: layout::STORAGE_WAL,
                }
            ),
            "unexpected error for storage v7 ReaderPin::acquire: {err:?}"
        );
        let v8 = crate::testing::Direct(
            base.with_ratchet(crate::testing::ratchet_at(layout::STORAGE_READER_PINS)),
        );
        let pin = crate::reader_pin::ReaderPin::acquire(&v8, CELL, 0).await.unwrap();
        assert!(matches!(
            layout::kind(pin.key()),
            Kind::ReaderPin { parent, at: 0 } if parent == CELL
        ));
        pin.release(&v8).await.unwrap();
    });
}

/// The record of `head`, a cell made of 39: every epoch's objects under its own path.
fn record(head: Head) -> Vec<u8> {
    Record::of(&Head { paths: Paths::NEW, origin_paths: Some(Paths::NEW), ..head }).encode()
}

fn head_disk() -> Head {
    Head {
        format: FORMAT.current,
        owner: 0x77,
        made: Made::Root,
        kind: Some(CellKind::Disk),
        epoch: 1,
        holder: 0x101,
        token: 3,
        ..Head::default()
    }
}

fn collector_lease() -> CollectorLease {
    let mut kinds = BTreeMap::new();
    kinds.insert("head".into(), Sum { objects: 1, bytes: 128 });
    kinds.insert("segment".into(), Sum { objects: 4, bytes: 65536 });
    CollectorLease {
        format: FORMAT.current,
        epoch: 9,
        holder: 0x42,
        until: 1_700_000_060_000,
        ended: 1_700_000_000_000,
        passed: Some(Passed {
            listing: Some([0xaa; 32]),
            usage: Usage { measured: 1_700_000_000_000, kinds },
        }),
    }
}

fn identity_obj() -> Identity {
    Identity { format: FORMAT.current, number: 3, id: 0xdead_beef_cafe_0003 }
}

fn registry_obj() -> Registry {
    Registry {
        format: FORMAT.current,
        version: 2,
        buckets: vec![
            Entry {
                number: 1,
                id: 0x1111,
                details: Details {
                    provider: Some("s3".into()),
                    region: Some("us-east-1".into()),
                    url: Some("s3://cladefs-root/prefix".into()),
                    endpoint: None,
                    kms: Some("aws-kms://us-east-1?key=alias/cladefs-{tenant}".into()),
                    master_key_id: None,
                },
            },
            Entry {
                number: 2,
                id: 0x2222,
                details: Details {
                    provider: Some("gcs".into()),
                    region: Some("us-central1".into()),
                    url: Some("gs://cladefs-two".into()),
                    endpoint: Some("https://storage.googleapis.com".into()),
                    kms: None,
                    master_key_id: Some("0123456789abcdef".into()),
                },
            },
        ],
    }
}

fn segment_footer() -> Footer {
    Footer {
        cell: CELL,
        segment: 9,
        epoch: 4,
        contents: Contents {
            commits: vec![layout::tag(4, 11), layout::tag(4, 12)],
            extents: vec![(ExtentId::new(CELL.id, 5), 0, 4096)],
            own: vec![(6, 8192)],
            frees: vec![ExtentId::new(PARENT.id, 1)],
            root: Some(b"root".to_vec()),
            next_sequence: 13,
            capacity: Some(1 << 30),
            continued: Some(Continued {
                commit: layout::tag(4, 13),
                extents: vec![(ExtentId::new(CELL.id, 14), 4096, 8192)],
            }),
            versions: vec![NewVersion { id: 0xbe, keep_last: Some(3) }],
        },
    }
}

fn checkpoint_table_footer() -> TableFooter {
    let mut spent = Spent::default();
    spent.insert(2);
    spent.insert(3);
    let mut state = State::new(CELL);
    state.next_sequence = 20;
    state.root = Some(b"ckpt-root".to_vec());
    state.last_commit = Some(layout::tag(4, 12));
    state.through = Some(9);
    state.spent = spent;
    state.capacity = Some(2 << 30);
    state.begun = Some(Begun {
        commit: layout::tag(4, 13),
        runs: vec![(
            ExtentId::new(CELL.id, 14),
            Location { key: layout::flat::segment(CELL, 9, 4).into(), offset: 4096, len: 8192 },
        )],
    });
    TableFooter {
        rest: layout::encode_versioned(&state),
        keys: vec![
            layout::flat::segment(CELL, 8, 4).into(),
            layout::flat::segment(CELL, 9, 4).into(),
        ],
        blocks: vec![Block {
            first: ExtentId::new(CELL.id, 5),
            offset: 0,
            len: 36,
            crc: 0x1234_5678,
        }],
        appendix: Appendix { offset: 36, len: 10, crc: 0x8765_4321 },
    }
}

fn evidence_key() -> String {
    layout::evidence(PARENT, 7, 5, 0x2a)
}

fn evidence_footer() -> evidence::Footer {
    evidence::Footer { format: FORMAT.current, key: evidence_key() }
}

fn evidence_units() -> Vec<Unit> {
    vec![
        Unit { extent: ExtentId::new(PARENT.id, 1), mib: 0, first: 9 },
        Unit { extent: ExtentId::new(PARENT.id, 2), mib: 3, first: 14 },
    ]
}

/// One key for every [`Kind`] variant (including `Former` format 28 head slots), pinning the key
/// grammar including base-32 bucket numbers (doc-28, board 10038).
fn grammar_keys() -> Vec<String> {
    vec![
        layout::flat::segment(CELL, 7, 2),
        layout::flat::extent(CELL, 2, 4, ExtentId::new(CELL.id, 9)),
        layout::flat::checkpoint(CELL, 7, 2),
        layout::head(CELL),
        layout::objectid_block(0x2a),
        layout::IDENTITY.to_owned(),
        layout::BUCKETS.to_owned(),
        layout::kek(0x2a),
        layout::collector_lease(CELL),
        format!("{}head/0000000000003", CELL.prefix()),
        layout::reference(PARENT, 7, CHILD),
        layout::retired(PARENT, 7, CHILD),
        layout::legacy_pin(PARENT, 7),
        layout::pin(PARENT, 7, 0x2a),
        layout::reader_pin(PARENT, 7, 0x2a),
        layout::legacy_hold(PARENT, 7, 0x1234),
        layout::hold(PARENT, 7, 0x1234, 0x2a),
        layout::mirror(PARENT, 7),
        layout::ephemeral_reference(PARENT, 7, 0x2a, CHILD),
        layout::ephemeral_index(0x2a, CELL, 7, CHILD),
        layout::decommissioned(0x1234, 0x2a),
        evidence_key(),
        layout::flat::wal(CELL, 2, 7),
        layout::state(CELL, 4, 2),
        layout::made(CELL),
        // cladefs: an epoch's objects under its own path (doc-33, Keys).
        Paths::NEW.segment(CELL, 7, 2),
        Paths::NEW.extent(CELL, 2, 4, ExtentId::new(CELL.id, 9)),
        Paths::NEW.checkpoint(CELL, 7, 2),
        Paths::NEW.wal(CELL, 2, 7),
        "unknown/key".to_owned(),
    ]
}

impl formats::golden::Family for BucketLayout {
    const FORMAT: formats::Format = FORMAT;

    fn write() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("head-root", record(Head { opened: Some(1), ..head_root() })),
            ("head-forking", record(head_forking())),
            ("head-clone", record(head_clone())),
            ("head-promoting", record(head_promoting())),
            ("head-disk", record(Head { opened: Some(1), ..head_disk() })),
            ("head-legacy", Record::of(&head_legacy()).encode()),
            ("head-made", record(head_made())),
            ("head-wal", record(head_wal())),
            ("head-wal-attached", record(head_wal_attached())),
            ("head-wal-clear", record(head_wal_clear())),
            ("state-root", EpochState::of(&head_root(), 4, 2).encode()),
            ("state-first", EpochState::of(&head_root(), 5, 0).encode()),
            ("state-fast-wal", EpochState::of(&head_fast_wal(), 3, 0).encode()),
            ("state-shared-fast-wal", EpochState::of(&head_shared_fast_wal(), 4, 1).encode()),
            (
                "state-keyed-shared-fast-wal",
                EpochState::of(&head_keyed_shared_fast_wal(), 4, 1).encode(),
            ),
            ("collector-lease", layout::encode(&collector_lease())),
            ("identity", layout::encode(&identity_obj())),
            ("registry", layout::encode(&registry_obj())),
            ("reference", layout::encode(&Reference::of(0x77))),
            ("retired", layout::encode(&Retired::NOW)),
            ("mirror", layout::encode(&Mirror::NOW)),
            ("mirror-copying", layout::encode(&Mirror::copying(0x42))),
            ("objectid", layout::encode(&BlockTaker::of(0x88))),
            ("segment-footer", layout::encode_segment_footer(&segment_footer())),
            ("own-extent-footer", layout::own_extent_footer(ExtentId::new(CELL.id, 42))),
            ("checkpoint-footer", table::encode_footer(&checkpoint_table_footer(), FORMAT.current)),
            ("checkpoint-appendix", checkpoint::encode_appendix(&[(8, 4, 4096), (9, 4, 8192)])),
            ("evidence-footer", layout::encode(&evidence_footer())),
            ("evidence-units", layout::encode(&evidence_units())),
            ("keys", grammar_keys().join("\n").into_bytes()),
        ]
    }

    fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
        match version {
            31 => match case {
                "head-root" | "head-forking" | "head-clone" => {
                    let head: layout::v31::Head =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if head.format != 31 {
                        return Err(format!("expected format 31 head, got {}", head.format));
                    }
                    Ok(format!("{head:#?}"))
                }
                "mirror" => {
                    let mirror: layout::v33::Mirror =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if mirror.format != 31 {
                        return Err(format!("expected format 31 mirror, got {}", mirror.format));
                    }
                    Ok(format!("{mirror:#?}"))
                }
                _ => Self::read_as(case, bytes, Some(31)),
            },
            32 | 33 => match case {
                "head-root" | "head-forking" | "head-clone" => {
                    let head: layout::v32::Head =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if head.format != version {
                        return Err(format!("expected format {version} head, got {}", head.format));
                    }
                    Ok(format!("{head:#?}"))
                }
                "mirror" => {
                    let mirror: layout::v33::Mirror =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if mirror.format != version {
                        return Err(format!(
                            "expected format {version} mirror, got {}",
                            mirror.format
                        ));
                    }
                    Ok(format!("{mirror:#?}"))
                }
                _ => Self::read_as(case, bytes, Some(version)),
            },
            34 => match case {
                "head-root" | "head-forking" | "head-clone" => {
                    let head: layout::v32::Head =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if head.format != 34 {
                        return Err(format!("expected format 34 head, got {}", head.format));
                    }
                    Ok(format!("{head:#?}"))
                }
                _ => Self::read_as(case, bytes, Some(34)),
            },
            35 => match case {
                "head-root" | "head-forking" | "head-clone" | "head-fast-wal" => {
                    let head: layout::v35::Head =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if head.format != 35 {
                        return Err(format!("expected format 35 head, got {}", head.format));
                    }
                    Ok(format!("{head:#?}"))
                }
                _ => Self::read_as(case, bytes, Some(35)),
            },
            36 => match case {
                "head-root" | "head-forking" | "head-clone" | "head-fast-wal"
                | "head-promoting" => {
                    let head: layout::v36::Head =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if head.format != 36 {
                        return Err(format!("expected format 36 head, got {}", head.format));
                    }
                    Ok(format!("{head:#?}"))
                }
                _ => Self::read_as(case, bytes, Some(36)),
            },
            37 => match case {
                "head-root" | "head-forking" | "head-clone" | "head-fast-wal"
                | "head-promoting" | "head-disk" => {
                    let head: layout::v37::Head =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if head.format != 37 {
                        return Err(format!("expected format 37 head, got {}", head.format));
                    }
                    // `formats/bucket-layout/37/head-*.txt` was frozen when discriminant 0's Rust
                    // variant was named `Kind::Fxfs` (before renaming it to `Kind::RemovedFxfs`;
                    // bincode encodes discriminant 0 identically). Normalize only the `kind` field's
                    // rendered variant name when checking the immutable v37 `.txt` snapshots.
                    Ok(format!("{head:#?}").replace(
                        "    kind: Some(\n        RemovedFxfs,\n    ),\n",
                        "    kind: Some(\n        Fxfs,\n    ),\n",
                    ))
                }
                _ => Self::read_as(case, bytes, Some(37)),
            },
            38 => match case {
                "head-root"
                | "head-forking"
                | "head-clone"
                | "head-fast-wal"
                | "head-shared-fast-wal"
                | "head-promoting"
                | "head-disk" => {
                    let head: layout::v38::Head =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if head.format != 38 {
                        return Err(format!("expected format 38 head, got {}", head.format));
                    }
                    Ok(format!("{head:#?}"))
                }
                _ => Self::read_as(case, bytes, Some(38)),
            },
            39 => match case {
                "head-root" | "head-forking" | "head-clone" | "head-promoting" | "head-disk"
                | "head-legacy" | "head-made" => {
                    let record: layout::v39::Record =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if record.format != 39 {
                        return Err(format!("expected format 39 record, got {}", record.format));
                    }
                    Ok(format!("{record:#?}"))
                }
                "state-root"
                | "state-first"
                | "state-fast-wal"
                | "state-shared-fast-wal"
                | "state-keyed-shared-fast-wal" => {
                    let state: layout::v39::EpochState =
                        layout::decode(bytes).map_err(|err| err.to_string())?;
                    if state.format != 39 {
                        return Err(format!("expected format 39 state, got {}", state.format));
                    }
                    Ok(format!("{state:#?}"))
                }
                _ => Self::read_as(case, bytes, Some(39)),
            },
            40 | 41 => Self::read_as(case, bytes, Some(version)),
            _ => Err(format!("no decoder of version {version}")),
        }
    }

    fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
        Self::read_as(case, bytes, None).map(drop)
    }

    fn fingerprint(version: u32) -> Option<String> {
        let head = match version {
            31 => layout::v31::Head::fingerprint(),
            32..=34 => layout::v32::Head::fingerprint(),
            35 => layout::v35::Head::fingerprint(),
            36 => layout::v36::Head::fingerprint(),
            37 => layout::v37::Head::fingerprint(),
            38 => layout::v38::Head::fingerprint(),
            39 => layout::v39::Record::fingerprint(),
            40 | 41 => Record::fingerprint(),
            _ => return None,
        };
        let mirror = match version {
            31..=33 => layout::v33::Mirror::fingerprint(),
            34..=41 => Mirror::fingerprint(),
            _ => return None,
        };
        let states = match version {
            39 => vec![format!("EpochState = {}", layout::v39::EpochState::fingerprint())],
            40.. => vec![format!("EpochState = {}", EpochState::fingerprint())],
            _ => Vec::new(),
        };
        Some(
            [
                format!("Head = {head}"),
                format!("CollectorLease = {}", CollectorLease::fingerprint()),
                format!("Identity = {}", Identity::fingerprint()),
                format!("Registry = {}", Registry::fingerprint()),
                format!("Reference = {}", Reference::fingerprint()),
                format!("Retired = {}", Retired::fingerprint()),
                format!("Mirror = {mirror}"),
                format!("BlockTaker = {}", BlockTaker::fingerprint()),
                format!("Footer = {}", Footer::fingerprint()),
                format!("OwnExtent = {}", ExtentId::fingerprint()),
                format!("TableFooter = {}", TableFooter::fingerprint()),
                format!("State = {}", State::fingerprint()),
                format!("EvidenceFooter = {}", evidence::Footer::fingerprint()),
                format!("EvidenceUnit = {}", Unit::fingerprint()),
            ]
            .into_iter()
            .chain(states)
            .collect::<Vec<_>>()
            .join("\n")
                + "\n",
        )
    }
}

impl BucketLayout {
    fn read_as(case: &str, bytes: &[u8], version: Option<u32>) -> Result<String, String> {
        let fmt = |res: Result<String, crate::Error>| res.map_err(|err| err.to_string());
        match case {
            "head-root"
            | "head-forking"
            | "head-clone"
            | "head-fast-wal"
            | "head-shared-fast-wal"
            | "head-promoting"
            | "head-disk"
            | "head-legacy"
            | "head-made"
            | "head-wal"
            | "head-wal-attached"
            | "head-wal-clear" => match crate::states::format_of(bytes) {
                Some(39..) => fmt(Record::decode(CELL, bytes).map(|record| format!("{record:#?}"))),
                _ => fmt(Head::decode(CELL, bytes).map(|head| format!("{head:#?}"))),
            },
            "state-root"
            | "state-first"
            | "state-fast-wal"
            | "state-shared-fast-wal"
            | "state-keyed-shared-fast-wal" => {
                let state: EpochState = layout::decode(bytes).map_err(|err| err.to_string())?;
                fmt(EpochState::decode(CELL, state.epoch, state.n, bytes)
                    .map(|state| format!("{state:#?}")))
            }
            "collector-lease" => {
                fmt(CollectorLease::decode(CELL, bytes).map(|lease| format!("{lease:#?}")))
            }
            "identity" => fmt(identity::parse(bytes).map(|id| format!("{id:#?}"))),
            "registry" => fmt(identity::parse_registry(bytes).map(|reg| format!("{reg:#?}"))),
            "reference" => fmt(Reference::decode(bytes).map(|r| format!("{r:#?}"))),
            "retired" => fmt(Retired::decode(bytes).map(|r| format!("{r:#?}"))),
            "mirror" | "mirror-copying" => fmt(Mirror::decode(bytes).map(|m| format!("{m:#?}"))),
            "objectid" => fmt(BlockTaker::decode(bytes).map(|b| format!("{b:#?}"))),
            "segment-footer" => {
                fmt(layout::decode_segment_footer(bytes).map(|f| format!("{f:#?}")))
            }
            "own-extent-footer" => {
                fmt(layout::decode_own_extent_footer(bytes).map(|e| format!("{e:#?}")))
            }
            "checkpoint-footer" => {
                fmt(checkpoint::Table::decode(bytes).map(|table| format!("{table:#?}")))
            }
            "checkpoint-appendix" => {
                fmt(checkpoint::decode_appendix(bytes).map(|lengths| format!("{lengths:#?}")))
            }
            "evidence-footer" => fmt(evidence::Footer::decode(bytes).map(|f| format!("{f:#?}"))),
            "evidence-units" => {
                fmt(layout::decode::<Vec<Unit>>(bytes).map(|units| format!("{units:#?}")))
            }
            "keys" => {
                let text = std::str::from_utf8(bytes).map_err(|err| err.to_string())?;
                let mut seen = Vec::new();
                let mut lines = Vec::new();
                for key in text.lines() {
                    let kind = layout::kind(key);
                    seen.push(kind.name());
                    let routed = layout::routed_to(key);
                    let owner = layout::owner(key);
                    lines.push(format!(
                        "{key} => {kind:?} (name={}, owner={owner:?}, routed={routed:?})",
                        kind.name()
                    ));
                }
                // Exhaustive check: every Kind variant is exercised by the corpus.
                for required in [
                    Kind::Segment { cell: CELL, segment: 0, epoch: 0 }.name(),
                    Kind::Extent { cell: CELL, epoch: 0, segment: 0, sequence: 0 }.name(),
                    Kind::Checkpoint { cell: CELL, segment: 0, epoch: 0 }.name(),
                    Kind::Head { cell: CELL }.name(),
                    Kind::ObjectIds { block: 0 }.name(),
                    Kind::Identity.name(),
                    Kind::Buckets.name(),
                    Kind::Kek { tenant: 0 }.name(),
                    Kind::CollectorLease { cell: CELL }.name(),
                    Kind::Former { cell: CELL, format: 28 }.name(),
                    Kind::Reference { parent: CELL, at: 0, child: CELL }.name(),
                    Kind::Retired { parent: CELL, at: 0, child: CELL }.name(),
                    Kind::Pin { parent: CELL, at: 0 }.name(),
                    Kind::Hold { parent: CELL, at: 0, bucket: 0 }.name(),
                    Kind::Mirror { cell: CELL, at: 0 }.name(),
                    Kind::Ephemeral { parent: CELL, at: 0, incarnation: 0, child: CELL }.name(),
                    Kind::EphemeralIndex { incarnation: 0 }.name(),
                    Kind::Decommissioned { incarnation: 0 }.name(),
                    Kind::Evidence { parent: CELL, at: 0, tenant: 0 }.name(),
                    Kind::Unknown.name(),
                ] {
                    if !seen.contains(&required) {
                        return Err(format!("missing key kind {required:?}"));
                    }
                }
                if version.is_some_and(|v| v >= 35) {
                    let wal = Kind::Wal { cell: CELL, epoch: 0, segment: 0 }.name();
                    if !seen.contains(&wal) {
                        return Err(format!("missing key kind {wal:?}"));
                    }
                }
                if version.is_some_and(|v| v >= 39) {
                    let state = Kind::State { cell: CELL, epoch: 0, n: 0 }.name();
                    let made = Kind::Made { cell: CELL }.name();
                    for required in [state, made] {
                        if !seen.contains(&required) {
                            return Err(format!("missing key kind {required:?}"));
                        }
                    }
                }
                if version.is_some_and(|v| v >= 41) {
                    let reader_pin = Kind::ReaderPin { parent: CELL, at: 0 }.name();
                    if !seen.contains(&reader_pin) {
                        return Err(format!("missing key kind {reader_pin:?}"));
                    }
                }
                Ok(lines.join("\n") + "\n")
            }
            _ => Err(format!("no case {case}")),
        }
    }
}
