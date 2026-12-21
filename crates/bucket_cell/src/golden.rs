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
    self, ActiveWal, CellId, Contents, Continued, EpochState, FORMAT, FastWal, Footer, Fsync, Head,
    Keys as _, Kind, Location, Mirror, NewVersion, Origin, Paths, Record, Reference, Retired,
    Version,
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
        // Older and newer versions refused before decoding the rest. Unchanged immutable framed
        // data footers stay readable from `DATA_FOOTER_FORMAT.oldest` (31) so metadata-only
        // migrations need no data copy; all metadata objects require `FORMAT.oldest` (39).
        let oldest = match name {
            "segment-footer"
            | "checkpoint-footer"
            | "checkpoint-appendix"
            | "own-extent-footer"
            | "evidence-footer" => crate::layout::DATA_FOOTER_FORMAT.oldest,
            _ => FORMAT.oldest,
        };
        for wrong in [oldest - 1, FORMAT.current + 1] {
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

/// A state naming a stream of `fast wal` v3 (doc-33, board 16189): its key K wrapped under
/// the cell's DEK.
fn head_keyed_shared_fast_wal() -> Head {
    let mut head = head_shared_fast_wal();
    let active = head.fast_wal.as_mut().and_then(|fw| fw.active.as_mut()).expect("its WAL");
    let shared = active.shared.as_mut().expect("its stream");
    let wrapped = std::array::from_fn(|at| u8::try_from(at).expect("40 bytes") ^ 0xa5);
    shared.key = Some(layout::SharedWalKey { dek_generation: 2, wrapped });
    head
}

/// Checks `EpochState::decode` round-trips keyed shared WAL streams and rejects illegal
/// `SharedWal` coordinates and pre-floor storage gates.
#[test]
fn epoch_state_validates_shared_wal_and_storage_gates() {
    let keyed = head_keyed_shared_fast_wal();
    let state = EpochState::of(&keyed, 4, 1);
    let decoded = EpochState::decode(CELL, 4, 1, &state.encode()).unwrap();
    assert_eq!(decoded.fast_wal, keyed.fast_wal);
    for gated in 1u32..formats::gates::OLDEST_STORAGE {
        assert!(matches!(
            state.encode_for_storage(gated),
            Err(crate::Error::Gates(formats::GateError::IncompatibleGate { knob: "storage", .. }))
        ));
    }
    for gated in formats::gates::OLDEST_STORAGE..formats::gates::OLDEST_WRITABLE_STORAGE {
        assert!(matches!(
            state.encode_for_storage(gated),
            Err(crate::Error::Gates(formats::GateError::BelowWriteFloor { .. }))
        ));
    }

    // Illegal SharedWal coordinates must be rejected at decode.
    let shared_head = head_shared_fast_wal();
    for bad in [
        layout::SharedWal { host_incarnation: 0, stream_epoch: 1, start_seg: 0, key: None },
        layout::SharedWal { host_incarnation: 1, stream_epoch: 0, start_seg: 0, key: None },
        layout::SharedWal { host_incarnation: 1, stream_epoch: 1, start_seg: u64::MAX, key: None },
    ] {
        let mut h = shared_head.clone();
        h.fast_wal.as_mut().unwrap().active.as_mut().unwrap().shared = Some(bad);
        let raw = EpochState::of(&h, 4, 1).encode();
        assert!(
            matches!(EpochState::decode(CELL, 4, 1, &raw), Err(crate::Error::Corrupt(_))),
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

/// Checks format 39 records and states convert cleanly to format 40+ (`wal: None`), while
/// `encode_for_storage` refuses storage levels below `OLDEST_WRITABLE_STORAGE` and writes format 41
/// for both writable storage levels (board 18791).
#[test]
fn v39_records_convert_and_encode_enforces_write_floor() {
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
    let state = EpochState::of(&head_root(), 4, 1);
    for below in formats::gates::OLDEST_STORAGE..formats::gates::OLDEST_WRITABLE_STORAGE {
        assert!(matches!(
            wal_rec.encode_for_storage(below),
            Err(crate::Error::Gates(formats::GateError::BelowWriteFloor { gated, floor }))
                if gated == below && floor == formats::gates::OLDEST_WRITABLE_STORAGE
        ));
        assert!(matches!(
            state.encode_for_storage(below),
            Err(crate::Error::Gates(formats::GateError::BelowWriteFloor { gated, floor }))
                if gated == below && floor == formats::gates::OLDEST_WRITABLE_STORAGE
        ));
    }
    for (writable, expected_fmt) in [
        (formats::gates::OLDEST_WRITABLE_STORAGE, 43u32),
        (formats::gates::CURRENT_STORAGE, FORMAT.current),
    ] {
        let (fmt, bytes) = wal_rec.encode_for_storage(writable).unwrap();
        assert_eq!(fmt, expected_fmt);
        let decoded = Record::decode(CELL, &bytes).unwrap();
        assert_eq!(decoded.format, expected_fmt);
        assert_eq!(decoded.level, Some(Fsync::Wal));
        assert_eq!(decoded.wal, Some(GOLDEN_WAL_UUID));

        let (sfmt, sbytes) = state.encode_for_storage(writable).unwrap();
        assert_eq!(sfmt, expected_fmt);
        assert_eq!(EpochState::decode(CELL, 4, 1, &sbytes).unwrap().format, expected_fmt);
    }
}

/// Checks format 40 records and states remain readable at format 42+, and expiring GC `ReaderPin`
/// creation works at the write floor and is refused below it (board 16957, board 18791).
#[test]
fn v40_records_convert_and_reader_pins_work_at_write_floor() {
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
    let (fmt_floor, bytes_floor) =
        wal_rec.encode_for_storage(formats::gates::OLDEST_WRITABLE_STORAGE).unwrap();
    assert_eq!(fmt_floor, 43);
    assert_eq!(Record::decode(CELL, &bytes_floor).unwrap().format, 43);

    futures::executor::block_on(async {
        let base = crate::testing::SimBucket::new();
        let below = formats::gates::OLDEST_WRITABLE_STORAGE - 1;
        let v7 = crate::testing::Direct(base.with_ratchet(crate::testing::ratchet_at(below)));
        let err = crate::reader_pin::ReaderPin::acquire(&v7, CELL, 0)
            .await
            .expect_err("storage below write floor must refuse ReaderPin::acquire");
        assert!(
            matches!(
                err,
                crate::Error::Gates(formats::GateError::BelowWriteFloor {
                    gated,
                    floor: formats::gates::OLDEST_WRITABLE_STORAGE,
                }) if gated == below
            ),
            "unexpected error for below-floor ReaderPin::acquire: {err:?}"
        );
        let v8 = crate::testing::Direct(
            base.with_ratchet(crate::testing::ratchet_at(formats::gates::OLDEST_WRITABLE_STORAGE)),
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
            ("head-transfer", record(head_transfer())),
            (
                "head-transfer-accepted",
                record({
                    let mut head = head_transfer();
                    head.transfer = Some(head.transfer.unwrap().decided(layout::Decision::Accept));
                    head
                }),
            ),
            ("head-ephemeral", record(head_ephemeral())),
            ("head-ephemeral-transfer", record(head_ephemeral_transfer())),
            ("head-peer-wal", record(head_peer_wal())),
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
            40 | 41 if case.starts_with("head-") => {
                let record: layout::v41::Record =
                    layout::decode(bytes).map_err(|e| e.to_string())?;
                Ok(format!("{record:#?}"))
            }
            42 if case.starts_with("head-") => {
                let record: layout::v42::Record =
                    layout::decode(bytes).map_err(|e| e.to_string())?;
                Ok(format!("{record:#?}"))
            }
            43 if case.starts_with("head-") => {
                let record: layout::v43::Record =
                    layout::decode(bytes).map_err(|e| e.to_string())?;
                Ok(format!("{record:#?}"))
            }
            40..=44 => Self::read_as(case, bytes, Some(version)),
            _ => Err(format!("no decoder of version {version}")),
        }
    }

    fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
        Self::read_as(case, bytes, None).map(drop)
    }

    fn fingerprint(version: u32) -> Option<String> {
        let head = match version {
            39 => layout::v39::Record::fingerprint(),
            40 | 41 => layout::v41::Record::fingerprint(),
            42 => layout::v42::Record::fingerprint(),
            43 => layout::v43::Record::fingerprint(),
            44 => Record::fingerprint(),
            _ => return None,
        };
        let mirror = match version {
            39..=44 => Mirror::fingerprint(),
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
            | "head-transfer-accepted"
            | "head-transfer"
            | "head-ephemeral"
            | "head-ephemeral-transfer"
            | "head-peer-wal"
            | "head-wal-clear" => {
                fmt(Record::decode(CELL, bytes).map(|record| format!("{record:#?}")))
            }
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

fn head_transfer() -> Head {
    let mut target_wal = GOLDEN_WAL_UUID;
    target_wal[15] ^= 1;
    Head {
        kind: Some(CellKind::Disk),
        transfer: Some(layout::Transfer::new(
            [7; 16],
            vec![(CELL.id, 1)],
            0x22,
            4,
            Some(target_wal),
        )),
        token: 3,
        swaps: 3,
        ..head_wal_attached()
    }
}

fn head_ephemeral() -> Head {
    let origin = Origin { parent: PARENT, at: 11, epoch: 2 };
    Head {
        format: FORMAT.current,
        owner: 0xbeef_0043,
        made: Made::Clone(origin),
        kind: Some(CellKind::Disk),
        ephemeral_owner: Some(0xfeed_face_0001),
        ..Head::default()
    }
}

fn head_ephemeral_transfer() -> Head {
    Head {
        swaps: 2,
        transfer: Some(layout::Transfer::new(
            [9; 16],
            vec![(CELL.id, 1)],
            0xfeed_face_0002,
            0,
            None,
        )),
        ..head_ephemeral()
    }
}

fn head_peer_wal() -> Head {
    Head {
        format: FORMAT.current,
        level: Some(layout::Fsync::Wal),
        wal: None,
        wal_peer: Some(layout::WalPeer {
            epoch: 1,
            incarnation: GOLDEN_WAL_UUID,
            addr: "10.0.1.42:9100".to_owned(),
        }),
        ..head_wal()
    }
}

#[test]
fn wal_peer_rejects_illegal_combinations_and_gates_until_storage_v12() {
    let base = Record::of(&Head { paths: Paths::NEW, ..head_peer_wal() });
    for storage in 1..formats::gates::OLDEST_STORAGE {
        assert!(matches!(
            base.encode_for_storage(storage),
            Err(crate::Error::Gates(formats::GateError::IncompatibleGate { knob: "storage", .. }))
        ));
    }
    for storage in formats::gates::OLDEST_STORAGE..formats::gates::OLDEST_WRITABLE_STORAGE {
        assert!(matches!(
            base.encode_for_storage(storage),
            Err(crate::Error::Gates(formats::GateError::BelowWriteFloor { gated, floor }))
                if gated == storage && floor == formats::gates::OLDEST_WRITABLE_STORAGE
        ));
    }
    assert!(matches!(
        base.encode_for_storage(layout::STORAGE_EPHEMERAL_HEAD),
        Err(crate::Error::FormatGated { needed: layout::STORAGE_PEER_WAL, .. })
    ));
    let (fmt, bytes) = base.encode_for_storage(layout::STORAGE_PEER_WAL).unwrap();
    assert_eq!(fmt, 44);
    assert_eq!(Record::decode(CELL, &bytes).unwrap(), base);

    // Downlevel v11 encoder still writes format 43 when `wal_peer` is absent.
    let plain = Record { wal_peer: None, ..base.clone() };
    let (fmt11, bytes11) = plain.encode_for_storage(layout::STORAGE_EPHEMERAL_HEAD).unwrap();
    assert_eq!(fmt11, 43);
    assert_eq!(Record::decode(CELL, &bytes11).unwrap(), Record { format: 43, ..plain });

    // Illegal combinations must be rejected at decode.
    let peer = base.wal_peer.clone().unwrap();
    let mut bad_uuid = GOLDEN_WAL_UUID;
    bad_uuid[6] = 0x40; // UUIDv4, not UUIDv7
    let bad_records = [
        Record { epoch: 0, ..base.clone() },
        Record { epoch: Head::FINAL, ..base.clone() },
        Record { shredded: true, ..base.clone() },
        Record { promoting: Some(7), ..base.clone() },
        Record { ephemeral_owner: Some(7), ..base.clone() },
        Record { wal: Some(GOLDEN_WAL_UUID), ..base.clone() },
        Record { wal_peer: Some(layout::WalPeer { epoch: 0, ..peer.clone() }), ..base.clone() },
        Record {
            wal_peer: Some(layout::WalPeer { epoch: base.epoch + 1, ..peer.clone() }),
            ..base.clone()
        },
        Record {
            wal_peer: Some(layout::WalPeer { incarnation: bad_uuid, ..peer.clone() }),
            ..base.clone()
        },
        Record {
            wal_peer: Some(layout::WalPeer { addr: String::new(), ..peer.clone() }),
            ..base.clone()
        },
        Record {
            wal_peer: Some(layout::WalPeer {
                addr: "a".repeat(layout::MAX_WAL_PEER_ADDR_LEN + 1),
                ..peer.clone()
            }),
            ..base.clone()
        },
        Record {
            wal_peer: Some(layout::WalPeer { addr: "10.0.1.42:9100\n".to_owned(), ..peer }),
            ..base.clone()
        },
    ];
    for bad in bad_records {
        assert!(Record::decode(CELL, &layout::encode(&bad)).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn ephemeral_owner_rejects_illegal_combinations_and_gates_until_storage_v11() {
    let base = Record::of(&Head { paths: Paths::NEW, ..head_ephemeral() });
    for storage in 1..formats::gates::OLDEST_STORAGE {
        assert!(matches!(
            base.encode_for_storage(storage),
            Err(crate::Error::Gates(formats::GateError::IncompatibleGate { knob: "storage", .. }))
        ));
    }
    for storage in formats::gates::OLDEST_STORAGE..formats::gates::OLDEST_WRITABLE_STORAGE {
        assert!(matches!(
            base.encode_for_storage(storage),
            Err(crate::Error::Gates(formats::GateError::BelowWriteFloor { gated, floor }))
                if gated == storage && floor == formats::gates::OLDEST_WRITABLE_STORAGE
        ));
    }
    let (fmt, bytes) = base.encode_for_storage(layout::STORAGE_EPHEMERAL_HEAD).unwrap();
    assert_eq!(fmt, 43);
    assert_eq!(Record::decode(CELL, &bytes).unwrap(), Record { format: 43, ..base.clone() });

    let xfer = Record::of(&Head { paths: Paths::NEW, ..head_ephemeral_transfer() });
    let (fmt, bytes) = xfer.encode_for_storage(layout::STORAGE_EPHEMERAL_HEAD).unwrap();
    assert_eq!(fmt, 43);
    assert_eq!(Record::decode(CELL, &bytes).unwrap(), Record { format: 43, ..xfer.clone() });

    // Illegal combinations must be rejected at decode.
    let bad_records = [
        Record { ephemeral_owner: Some(0), ..base.clone() },
        Record { epoch: 1, ..base.clone() },
        Record { epoch: Head::FINAL, ..base.clone() },
        Record { promoting: Some(0xfeed_face_0001), ..base.clone() },
        Record { shredded: true, ..base.clone() },
        Record { wal: Some(GOLDEN_WAL_UUID), ..base.clone() },
        Record { holder: 1, ..base.clone() },
        Record { token: 1, ..base.clone() },
        Record { made: Made::Own, ..base.clone() },
        // Ephemeral transfer targeting the same incarnation or with non-zero token / WAL.
        Record {
            transfer: Some(layout::Transfer::new(
                [9; 16],
                vec![(CELL.id, 1)],
                0xfeed_face_0001,
                0,
                None,
            )),
            swaps: 2,
            ..base.clone()
        },
        Record {
            transfer: Some(layout::Transfer::new(
                [9; 16],
                vec![(CELL.id, 1)],
                0xfeed_face_0002,
                1,
                None,
            )),
            swaps: 2,
            ..base.clone()
        },
        Record {
            transfer: Some(layout::Transfer::new(
                [9; 16],
                vec![(CELL.id, 1)],
                0xfeed_face_0002,
                0,
                Some(GOLDEN_WAL_UUID),
            )),
            swaps: 2,
            ..base.clone()
        },
    ];
    for bad in bad_records {
        assert!(Record::decode(CELL, &layout::encode(&bad)).is_err(), "accepted {bad:?}");
    }
    // Non-zero end with ephemeral_owner must be rejected in Head::joined.
    let state = EpochState { epoch: 0, end: 1, ..EpochState::default() };
    assert!(Head::joined(CELL, base, Some(state)).is_err());
}

#[test]
fn transfer_rejects_illegal_owners_and_downlevel_encoders() {
    let head = Head { paths: Paths::NEW, ..head_transfer() };
    let record = Record::of(&head);
    for storage in 1..formats::gates::OLDEST_STORAGE {
        assert!(matches!(
            record.encode_for_storage(storage),
            Err(crate::Error::Gates(formats::GateError::IncompatibleGate { knob: "storage", .. }))
        ));
    }
    for storage in formats::gates::OLDEST_STORAGE..formats::gates::OLDEST_WRITABLE_STORAGE {
        assert!(matches!(
            record.encode_for_storage(storage),
            Err(crate::Error::Gates(formats::GateError::BelowWriteFloor { gated, floor }))
                if gated == storage && floor == formats::gates::OLDEST_WRITABLE_STORAGE
        ));
    }
    let (fmt11, bytes11) = record.encode_for_storage(11).unwrap();
    assert_eq!(fmt11, 43);
    assert_eq!(Record::decode(CELL, &bytes11).unwrap(), Record { format: 43, ..record.clone() });
    let (fmt12, bytes12) = record.encode_for_storage(12).unwrap();
    assert_eq!(fmt12, 44);
    assert_eq!(Record::decode(CELL, &bytes12).unwrap(), record);
    for invalid in [
        layout::Transfer::new([0; 16], vec![(CELL.id, 1)], 22, 4, Some(layout::new_wal_uuid_v7())),
        layout::Transfer::new(
            [1; 16],
            vec![(CELL.id, 1)],
            record.holder,
            4,
            Some(layout::new_wal_uuid_v7()),
        ),
        layout::Transfer::new(
            [1; 16],
            vec![(CELL.id, 1)],
            22,
            record.token,
            Some(layout::new_wal_uuid_v7()),
        ),
        layout::Transfer::new([1; 16], vec![(CELL.id, 1)], 22, 4, Some(GOLDEN_WAL_UUID)),
        layout::Transfer::new([1; 16], vec![(CELL.id, 1)], 22, 4, Some([0; 16])),
        layout::Transfer::new([1; 16], vec![(CELL.id, 1)], 22, 4, None),
    ] {
        let bad = Record { transfer: Some(invalid), ..record.clone() };
        assert!(bad.encode_for_storage(11).is_err());
        assert!(bad.encode_for_storage(12).is_err());
        assert!(Record::decode(CELL, &layout::encode(&bad)).is_err());
    }
}

#[test]
fn transfer_reserves_room_for_either_decision_with_unknown_fields() {
    let record = Record::of(&Head { paths: Paths::NEW, ..head_transfer() });
    let plan = record.transfer.as_ref().unwrap();
    let encoded = serde_json::to_value(plan).unwrap();
    let mut fields: serde_json::Value = serde_json::from_str(encoded.as_str().unwrap()).unwrap();
    fields["extension"] = "".into();
    let base = serde_json::to_string(&fields).unwrap().len();
    // "Accept" takes four bytes more than null. Include both edges of
    // the input limit and every size in between the two decision limits.
    for len in 4091..=4097 {
        fields["extension"] = "x".repeat(len - base).into();
        let wire = layout::encode(&fields.to_string());
        let transfer: layout::Transfer = match layout::decode(&wire) {
            Ok(t) => t,
            Err(_) if len > 4096 => continue,
            Err(err) => panic!("{err}"),
        };
        let pending = Record { transfer: Some(transfer.clone()), ..record.clone() };
        if len > 4092 {
            assert!(pending.encode_for_storage(11).is_err(), "accepted {len} bytes");
            assert!(Record::decode(CELL, &layout::encode(&pending)).is_err());
        } else {
            let (_, bytes11) = pending.encode_for_storage(11).unwrap();
            assert_eq!(
                Record::decode(CELL, &bytes11).unwrap(),
                Record { format: 43, ..pending.clone() }
            );
            let (_, bytes12) = pending.encode_for_storage(12).unwrap();
            assert_eq!(Record::decode(CELL, &bytes12).unwrap(), pending);
        }
        for (decision, extra) in [(layout::Decision::Accept, 4), (layout::Decision::Abort, 3)] {
            let decided = Record { transfer: Some(transfer.decided(decision)), ..record.clone() };
            if len + extra > 4096 {
                assert!(decided.encode_for_storage(11).is_err());
                assert!(decided.encode_for_storage(12).is_err());
            } else {
                let (_, bytes11) = decided.encode_for_storage(11).unwrap();
                assert_eq!(
                    Record::decode(CELL, &bytes11).unwrap(),
                    Record { format: 43, ..decided.clone() }
                );
                let (_, bytes12) = decided.encode_for_storage(12).unwrap();
                assert_eq!(Record::decode(CELL, &bytes12).unwrap(), decided);
            }
        }
    }
}
