// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 17055. Compare read-only observations with the writer and the real collector.
#![cfg(not(madsim))]

use bucket_cell::collector::{
    Collector,
    explain::{Explanation, Fate, Source},
};
use bucket_cell::evidence::{self, Of, Unit};
use bucket_cell::layout::{CellId, NewVersion, Origin, test_cell};
use bucket_cell::testing::{self, Direct, Fault, SimBucket, VERSION};
use bucket_cell::{Bucket, Commit, Error, SegmentBuilder, Writer, layout, lifecycle, reader_pin};
use extent_device::ExtentId;
use futures::executor::block_on;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

async fn commit(writer: &Writer<Direct>, commit: Commit, versions: &[u64]) -> u64 {
    let cuts = versions.iter().map(|&id| NewVersion { id, keep_last: None }).collect();
    let closed = SegmentBuilder::from(commit).close_with_versions(&mut writer.chain(), cuts);
    let segment =
        writer.add_segment(closed.frame_as(writer.keys().encrypting(), writer.framing())).unwrap();
    writer.upload(segment).await.unwrap();
    writer.acknowledge().await.unwrap();
    writer.state_now().await.unwrap();
    segment
}

// Two compressible segments and a standalone extent. The head keeps one extent of the first
// segment. An exact checkpoint at the cut and one at the head separate data from replay needs.
async fn image(bucket: &Arc<Direct>, cell: CellId, names: &[u64]) -> (Writer<Direct>, Origin) {
    lifecycle::create(&**bucket, cell, 0).await.unwrap();
    let writer = Writer::open(bucket.clone(), cell, 10, 1).await.unwrap();
    let first = writer.chain().next_sequence();
    let extent = |i| ExtentId::new(cell.id, first + i);
    commit(
        &writer,
        Commit {
            tag: 1,
            capacity: Some(1 << 40),
            extents: vec![(extent(0), vec![1; 4096]), (extent(1), vec![2; 8192])],
            ..Commit::default()
        },
        &[],
    )
    .await;
    let at = commit(
        &writer,
        Commit {
            tag: 2,
            extents: vec![(extent(2), vec![3; 16384])],
            own: vec![(first + 3, vec![4; 32768])],
            ..Commit::default()
        },
        names,
    )
    .await;
    writer.checkpoint().await.unwrap();
    commit(
        &writer,
        Commit { tag: 3, frees: vec![extent(1), extent(2), extent(3)], ..Commit::default() },
        &[],
    )
    .await;
    writer.checkpoint().await.unwrap();
    writer.state_now().await.unwrap();
    let origin = Origin { parent: cell, at, epoch: writer.epoch() };
    (writer, origin)
}

// Every retaining path must lead to a state the operator can find in the report.
fn assert_sources_resolve(report: &Explanation) {
    let sources: BTreeSet<_> = report.states.iter().map(|s| s.source).collect();
    for object in &report.objects {
        let paths = &object.paths;
        for source in paths.data.iter().chain(&paths.recovery).chain(&paths.evidence_for) {
            assert!(sources.contains(source), "missing {source:?} for {object:?}");
        }
    }
}

// Compare keys and stored sizes, including any pre-existing garbage and state turnover.
// A missing candidate, a spurious one or double counting any shared object fails this check.
async fn compare(bucket: &Direct, writer: &Writer<Direct>, id: u64) -> Explanation {
    let cell = writer.cell();
    let gc = Collector::new();
    let before = bucket.list("").await.unwrap();
    let head = bucket_cell::states::trusted(bucket, cell).await.unwrap();
    let report = gc.explain_cell(bucket, cell, Some(id)).await.unwrap();
    assert_sources_resolve(&report);
    assert_eq!(bucket.list("").await.unwrap(), before);
    assert_eq!(bucket_cell::states::trusted(bucket, cell).await.unwrap(), head);
    let existing = gc.dry_run_cell(bucket, cell).await.unwrap().doomed;
    let mut expected: BTreeMap<_, _> = existing.into_iter().map(|m| (m.key, m.size)).collect();
    for obj in report.objects.iter().filter(|o| o.fate == Fate::ReplacedState) {
        assert!(expected.insert(obj.key.clone().unwrap(), obj.bytes).is_none());
    }
    let baseline = expected.values().sum::<u64>();
    for obj in report.objects.iter().filter(|o| o.fate == Fate::Reclaimable) {
        assert!(expected.insert(obj.key.clone().unwrap(), obj.bytes).is_none());
    }
    writer.drop_versions(&BTreeSet::from([id])).await.unwrap();
    let before_sweep = bucket.list(&cell.prefix()).await.unwrap();
    let swept = gc.collect_cell(bucket, cell, id + 100).await.unwrap();
    let after = bucket.list(&cell.prefix()).await.unwrap();
    let actual: BTreeMap<_, _> = before_sweep
        .into_iter()
        .filter(|m| !after.iter().any(|a| a.key == m.key))
        .map(|m| (m.key, m.size))
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(swept.deleted_bytes, baseline + report.drop.as_ref().unwrap().reclaimable_bytes);
    report
}

#[test]
fn sparse_version_drop_matches_whole_objects_after_last_name() {
    block_on(async {
        let bucket = Arc::new(Direct(SimBucket::new()));
        let (writer, origin) = image(&bucket, test_cell(1), &[VERSION, 11]).await;
        let extent = *writer.state().extents.keys().next().unwrap();
        evidence::write(
            &*bucket,
            Of { origin, tenant: writer.cell().tenant },
            &[Unit { extent, mib: 0, first: 1 }],
            testing::encrypting(writer.cell()),
        )
        .await
        .unwrap();
        let first = compare(&bucket, &writer, VERSION).await;
        let estimate = first.drop.unwrap();
        assert_eq!(estimate.logical_bytes, 61440);
        assert_eq!(estimate.reclaimable_bytes, 0);
        assert_eq!(estimate.compaction_logical_bytes, 0);
        let state = first.states.iter().find(|s| s.source == Source::Origin(origin.at)).unwrap();
        assert_eq!(state.capacity_bytes, Some(1 << 40));
        assert_eq!(state.versions, ["a", "b"]);
        let last = compare(&bucket, &writer, 11).await;
        let estimate = last.drop.unwrap();
        assert_eq!(estimate.compaction_logical_bytes, 8192);
        let partial = last.objects.iter().find(|o| o.paths.data.len() == 2).unwrap();
        assert_eq!(estimate.shared_physical_bytes, partial.bytes);
        assert!(partial.paths.data.contains(&Source::Head));
        let mut kinds: Vec<_> =
            last.objects.iter().filter(|o| o.fate == Fate::Reclaimable).map(|o| o.kind).collect();
        kinds.sort();
        assert_eq!(kinds, ["checkpoint", "evidence", "extent", "segment"]);
    });
}

#[test]
fn versions_at_different_segments_share_replay_until_the_last_drop() {
    block_on(async {
        let bucket = Arc::new(Direct(SimBucket::new()));
        let (writer, origin) = image(&bucket, test_cell(1), &[VERSION]).await;
        // The first origin has its own checkpoint. Two later origins replay from a newer one.
        let first = commit(&writer, Commit { tag: 4, ..Commit::default() }, &[12]).await;
        let second = commit(&writer, Commit { tag: 5, ..Commit::default() }, &[13]).await;
        commit(&writer, Commit { tag: 6, ..Commit::default() }, &[]).await;
        writer.checkpoint().await.unwrap();
        let report = compare(&bucket, &writer, 12).await;
        assert!(report.states.iter().any(|s| s.source == Source::Origin(origin.at)));
        assert!(report.objects.iter().any(|o| o.kind == "segment"
            && o.paths.recovery
                == BTreeSet::from([Source::Origin(first), Source::Origin(second)])));
        assert_eq!(report.drop.unwrap().reclaimable_bytes, 0);
        assert!(compare(&bucket, &writer, 13).await.drop.unwrap().reclaimable_bytes > 0);
        assert!(compare(&bucket, &writer, VERSION).await.drop.unwrap().reclaimable_bytes > 0);
    });
}

#[test]
fn replay_keeps_dead_data_until_the_next_checkpoint() {
    block_on(async {
        let bucket = Arc::new(Direct(SimBucket::new()));
        let cell = test_cell(1);
        let id = ExtentId::new(cell.id, 1);
        let (writer, origin) = testing::versioned(&bucket, cell, vec![(id, vec![5; 4096])]).await;
        commit(&writer, Commit { tag: 11, frees: vec![id], ..Commit::default() }, &[]).await;
        let report = compare(&bucket, &writer, VERSION).await;
        let data = report
            .objects
            .iter()
            .find(|o| o.paths.data.contains(&Source::Origin(origin.at)))
            .unwrap();
        assert!(data.paths.recovery.contains(&Source::Head));
        let estimate = report.drop.unwrap();
        assert!(!estimate.origin_kept);
        assert_eq!(estimate.reclaimable_bytes, 0);
        assert_eq!(estimate.shared_physical_bytes, 0);
        assert_eq!(estimate.recovery_only_logical_bytes, 4096);
        assert_eq!(estimate.recovery_only_physical_bytes, data.bytes);
        writer.checkpoint().await.unwrap();
        writer.state_now().await.unwrap();
        Collector::new().collect_cell(&*bucket, cell, 111).await.unwrap();
        assert!(!bucket.0.keys().contains(data.key.as_ref().unwrap()));
    });
}

#[test]
fn nested_and_cross_tenant_forks_keep_the_origin_without_disclosing_the_other_tenant() {
    block_on(async {
        let bucket = Arc::new(Direct(SimBucket::new()));
        let (cell, child, grandchild) = (test_cell(1), test_cell(2), test_cell(3));
        let (writer, origin) = image(&bucket, cell, &[VERSION]).await;
        testing::fork_version(&*bucket, child, VERSION, origin, 17).await.unwrap();
        let child_writer = Writer::open(bucket.clone(), child, 22, 2).await.unwrap();
        let at = testing::versioned_by(&child_writer, Vec::new(), 12).await;
        child_writer.state_now().await.unwrap();
        let from = Origin { parent: child, at, epoch: child_writer.epoch() };
        testing::fork_version(&*bucket, grandchild, 12, from, 23).await.unwrap();
        let inherited = Collector::new().explain_cell(&*bucket, child, Some(12)).await.unwrap();
        assert_eq!(inherited.parent, Some(cell.to_string()));
        assert_eq!(inherited.parent_at, Some(origin.at));
        assert!(inherited.states.iter().all(|s| s.inherited_logical_bytes == 61440));
        assert!(inherited.drop.unwrap().origin_kept);
        lifecycle::delete(&*bucket, child, 25, 3).await.unwrap();
        let deleted = Collector::new().explain_cell(&*bucket, child, None).await.unwrap();
        assert_sources_resolve(&deleted);
        assert_eq!(deleted.states.len(), 1);
        assert_eq!(deleted.states[0].source, Source::Origin(at));
        let private = CellId { tenant: 987654, id: 124578 };
        writer.share_version(VERSION, true).await.unwrap();
        testing::fork_version(&*bucket, private, VERSION, origin, 29).await.unwrap();
        // Relisting an expired reader at a still-referenced origin inhibits pass caching.
        // It must not hide the surviving forks or count the reader as a live hold.
        reader_pin::ReaderPin::acquire(&*bucket, cell, origin.at).await.unwrap();
        bucket.0.advance(reader_pin::PIN_STALE + 1);
        let (report, requests) =
            bucket.0.served(Collector::new().explain_cell(&*bucket.0, cell, None));
        let report = report.unwrap();
        assert!(requests.iter().all(|r| !r.contains(&private.prefix())
            && !r.starts_with("put ")
            && !r.starts_with("delete ")));
        assert!(report.references.iter().any(|r| r.status == "expired"));
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains(&private.to_string()));
        assert!(report.references.iter().any(|r| r.child.as_deref() == Some("other tenant")));
        assert!(
            report
                .references
                .iter()
                .any(|r| r.parent == child.to_string() && r.child == Some(grandchild.to_string()))
        );
        let report = compare(&bucket, &writer, VERSION).await;
        assert_eq!(report.drop.unwrap().reclaimable_bytes, 0);
    });
}

#[test]
fn pin_expiry_and_decommissioned_host_retirement_have_different_pass_boundaries() {
    block_on(async {
        for expired in [false, true] {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let bucket = Arc::new(Direct(sim.clone()));
            let (writer, origin) = image(&bucket, test_cell(1), &[VERSION]).await;
            let pin =
                reader_pin::ReaderPin::acquire(&*bucket, writer.cell(), origin.at).await.unwrap();
            sim.advance(reader_pin::PIN_STALE + u64::from(expired));
            // Pass 1 reaps an expired reader pin while preserving the origin (passPrefixes,
            // board 18881); pass 2 then reclaims the origin's bytes once `<C>refs/<at>/` is empty.
            let report = compare(&bucket, &writer, VERSION).await;
            assert_eq!(report.drop.unwrap().reclaimable_bytes, 0);
            assert_eq!(report.references.iter().any(|r| r.status == "expired"), expired);
            assert_eq!(!sim.keys().contains(&pin.key().to_owned()), expired);
            let next =
                bucket_cell::collector::collect_cell(&*bucket, writer.cell(), 82).await.unwrap();
            assert_eq!(next.deleted_bytes > 0, expired);
        }
        let bucket = Arc::new(Direct(SimBucket::new()));
        let (writer, origin) = image(&bucket, test_cell(1), &[VERSION]).await;
        put_legacy_ephemeral_ref(&*bucket, origin, 42, test_cell(4)).await;
        let number = layout::ephemeral_bucket(origin.parent);
        lifecycle::decommission(&*bucket, &BTreeSet::from([number]), 42, 0).await.unwrap();
        let gc = Collector::new();
        let report = gc.explain_cell(&*bucket, writer.cell(), Some(VERSION)).await.unwrap();
        assert!(report.references.iter().any(|r| r.status.starts_with("retiring")));
        assert_eq!(report.drop.unwrap().reclaimable_bytes, 0);
        writer.drop_versions(&BTreeSet::from([VERSION])).await.unwrap();
        let first =
            bucket_cell::collector::collect_cell(&*bucket, writer.cell(), 81).await.unwrap();
        assert!(first.retired > 0);
        let next = bucket_cell::collector::collect_cell(&*bucket, writer.cell(), 82).await.unwrap();
        assert!(next.deleted_bytes > 0);
    });
}

#[test]
fn mirror_hold_keeps_original_without_counting_or_mutating_copy() {
    block_on(async {
        let sim = SimBucket::new().at(1);
        let bucket = Arc::new(Direct(sim.clone()));
        let own = Direct(sim.at(2).own());
        let cell = test_cell((1 << 48) | 7);
        let (writer, origin) = image(&bucket, cell, &[VERSION]).await;
        let mirrored =
            bucket_cell::mirror::mirror(&*bucket, &own, 2, cell, origin.at).await.unwrap();
        assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
        let copy = own.list("").await.unwrap();
        assert!(!copy.is_empty());
        let report = compare(&bucket, &writer, VERSION).await;
        assert!(report.references.iter().any(|r| r.mirror_bucket == Some(2)));
        assert_eq!(report.drop.unwrap().reclaimable_bytes, 0);
        assert_eq!(own.list("").await.unwrap(), copy);
    });
}

#[test]
fn pin_appearing_after_survey_invalidates_estimate() {
    let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
    let bucket = Arc::new(Direct(sim.clone()));
    let (writer, origin) = block_on(image(&bucket, test_cell(1), &[VERSION]));
    let gc = Collector::new();
    let mut running = std::pin::pin!(gc.explain_cell(&*sim, writer.cell(), Some(VERSION)));
    let mut context = std::task::Context::from_waker(futures::task::noop_waker_ref());
    let mut inserted = false;
    let result = loop {
        if let std::task::Poll::Ready(done) = running.as_mut().poll(&mut context) {
            break done;
        }
        let request = sim.describe(0);
        sim.complete(0, Fault::None);
        if request == format!("list {}", layout::references(writer.cell())) {
            block_on(reader_pin::ReaderPin::acquire(&*bucket, writer.cell(), origin.at)).unwrap();
            inserted = true;
        }
    };
    assert!(inserted);
    assert!(matches!(result, Err(Error::Raced)));
}

#[test]
fn cli_never_probes_or_publishes_partial_savings() {
    use bucket_cell::s3_server::{BUCKET, S3Server};
    use std::process::Command;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let server = S3Server::start(None);
        let bucket = server.bucket("explain");
        bucket_cell::identity::format(&*bucket, &Default::default()).await.unwrap();
        let cell = test_cell(1);
        let (writer, origin) =
            testing::versioned(&bucket, cell, vec![(ExtentId::new(cell.id, 1), vec![2; 4096])])
                .await;
        writer.checkpoint().await.unwrap();
        writer.state_now().await.unwrap();
        let private_key = evidence::write(
            &*bucket,
            Of { origin, tenant: 87654 },
            &[Unit { extent: ExtentId::new(cell.id, 1), mib: 0, first: 1 }],
            testing::encrypting(cell),
        )
        .await
        .unwrap();
        let run = |extra: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_cladefs-gc"))
                .env_clear()
                .envs(server.options().into_iter().map(|(k, v)| (k.to_ascii_uppercase(), v)))
                .arg(format!("s3://{BUCKET}/explain"))
                .args(["--explain", "1/1", "--drop-version", "a"])
                .args(extra)
                .output()
                .unwrap()
        };
        let unchanged = bucket.list("").await.unwrap();
        let writes = || {
            let requests = server.requests();
            ["put", "delete", "delete-objects"]
                .map(|op| requests.get(op).copied().unwrap_or_default())
        };
        let before = writes();
        let ok = run(&[]);
        assert!(ok.status.success(), "{ok:?}");
        let json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
        assert_eq!(json["drop"]["logical_bytes"], 4096);
        assert!(!String::from_utf8_lossy(&ok.stdout).contains(&private_key));
        let recording =
            json["objects"].as_array().unwrap().iter().find(|o| o["kind"] == "evidence").unwrap();
        assert!(recording["key"].is_null());
        assert_eq!(json["drop"]["reclaimable_bytes"], recording["bytes"]);
        assert!(!run(&["--delete-tenant", "1"]).status.success());
        assert_eq!(bucket.list("").await.unwrap(), unchanged);
        assert_eq!(writes(), before);

        // A reference to a cell in a bucket absent from this registry. The home cell is
        // readable but a same-tenant retaining path is incomplete.
        let child = test_cell((2 << 48) | 29);
        testing::fork_version(&*bucket, child, VERSION, origin, 14).await.unwrap();
        let failed = |why: &str| {
            let result = run(&[]);
            assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
            assert!(String::from_utf8_lossy(&result.stderr).contains(why), "{result:?}");
        };
        failed("bucket 2");
        bucket.delete(&layout::reference(cell, origin.at, child)).await.unwrap();
        let data = writer.state().extents.values().next().unwrap().key.clone();
        bucket.delete(&data).await.unwrap();
        failed("missing recovery object");
        server.answering(Some(403));
        failed("refuses");
    });
}

#[test]
fn delete_tenant_refuses_root_below_write_floor_without_half_deleting() {
    use bucket_cell::s3_server::{BUCKET, S3Server};
    use formats::gates::{CURRENT_REMOVED_FXFS, Gates, OLDEST_WRITABLE_STORAGE};
    use std::process::Command;

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let floor = OLDEST_WRITABLE_STORAGE;
        let below = floor - 1;
        let server = S3Server::start(None);
        let root_url = format!("s3://{BUCKET}/root");
        let member_url = format!("s3://{BUCKET}/member");
        let root = server.bucket("root");
        let member = server.bucket("member");

        let root_details =
            bucket_cell::identity::Details { url: Some(root_url.clone()), ..Default::default() };
        let member_details =
            bucket_cell::identity::Details { url: Some(member_url.clone()), ..Default::default() };
        let (_, registry) =
            bucket_cell::identity::add(&*root, &root_details, &*member, member_details)
                .await
                .unwrap();
        bucket_cell::identity::spread(&registry, &*member).await.unwrap();

        // Create a live cell of tenant 1 in member bucket 2.
        let cell = CellId { tenant: 1, id: (2u64 << 48) | 1 };
        lifecycle::create(&*member, cell, 10).await.unwrap();
        assert!(!bucket_cell::head::get(&*member, cell).await.unwrap().unwrap().deleted());

        // Set root (bucket 1) below the write floor (storage 7) and member (bucket 2) at the
        // floor (storage 8).
        let root_meta = bucket_cell::metadata::Metadata::new(
            Gates { storage: below, removed_fxfs: CURRENT_REMOVED_FXFS },
            BTreeSet::from([below]),
        )
        .encode();
        root.put(
            layout::METADATA,
            bytes::Bytes::from(root_meta),
            bucket_cell::bucket::PutMode::Overwrite,
        )
        .await
        .unwrap();
        let member_meta = bucket_cell::metadata::Metadata::new(
            Gates { storage: floor, removed_fxfs: CURRENT_REMOVED_FXFS },
            BTreeSet::from([floor]),
        )
        .encode();
        member
            .put(
                layout::METADATA,
                bytes::Bytes::from(member_meta),
                bucket_cell::bucket::PutMode::Overwrite,
            )
            .await
            .unwrap();

        let root_before = root.list("").await.unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_cladefs-gc"))
            .env_clear()
            .envs(server.options().into_iter().map(|(k, v)| (k.to_ascii_uppercase(), v)))
            .arg(&member_url)
            .args(["--delete-tenant", "1"])
            .output()
            .unwrap();

        assert!(
            !output.status.success(),
            "--delete-tenant must refuse root below floor: {output:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("write floor") && stderr.contains("cladefsctl ratchet"),
            "stderr must name the write floor and cladefsctl ratchet: {stderr}"
        );
        assert_eq!(
            root.list("").await.unwrap(),
            root_before,
            "root bucket objects must remain unchanged"
        );
        assert!(
            !bucket_cell::head::get(&*member, cell).await.unwrap().unwrap().deleted(),
            "member cell must not be deleted when root events publish is refused"
        );
    });
}

#[test]
fn cli_refuses_pre_39_and_pre_ratchet_buckets_across_commands() {
    use bucket_cell::s3_server::{BUCKET, S3Server};
    use std::process::Command;

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let server = S3Server::start(None);
        let run = |prefix: &str, args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_cladefs-gc"))
                .env_clear()
                .envs(server.options().into_iter().map(|(k, v)| (k.to_ascii_uppercase(), v)))
                .arg(format!("s3://{BUCKET}/{prefix}"))
                .args(args)
                .output()
                .unwrap()
        };

        // Storage-5 bucket (`metadata.json` with storage 5).
        let old = server.bucket("old-storage-5");
        let meta = br#"{"format":1,"storage":5,"fxfs":66,"storage_versions":[5]}"#;
        old.put(layout::METADATA, meta.to_vec().into(), bucket_cell::bucket::PutMode::Create)
            .await
            .unwrap();
        for args in [&[][..], &["--cells"], &["--usage"], &["--dry-run"], &["--explain", "0/1"]] {
            let out = run("old-storage-5", args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "args {args:?} must fail on storage 5");
            assert!(
                stderr.contains("storage is gated at version 5"),
                "args {args:?}: unexpected stderr: {stderr}"
            );
        }

        // Pre-ratchet non-empty bucket (no `metadata.json` or `formats`).
        let pre = server.bucket("pre-ratchet");
        pre.put("some-object", b"x".to_vec().into(), bucket_cell::bucket::PutMode::Create)
            .await
            .unwrap();
        for args in [&[][..], &["--cells"], &["--usage"], &["--dry-run"]] {
            let out = run("pre-ratchet", args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "args {args:?} must fail on pre-ratchet bucket");
            assert!(
                stderr.contains("storage is gated at version 1"),
                "args {args:?}: unexpected stderr: {stderr}"
            );
        }
    });
}

// Directory bucket order for this origin: receiving incarnation (or promoted fork
// reference), stale pin, sending incarnation. Page one ends at the pin. Migration
// and promotion publish the new key before retiring the old, so the common prefix
// never disappears (boards 18881, 18883, 18894).
/// Writes a legacy pre-v11 ephemeral reference + index directly into the bucket for testing
/// backward-compatible legacy keeper retirement in the collector.
async fn put_legacy_ephemeral_ref(
    bucket: &impl Bucket,
    origin: Origin,
    incarnation: u64,
    child: CellId,
) {
    let index = layout::ephemeral_index(incarnation, origin.parent, origin.at, child);
    let _ = bucket
        .put(&index, bytes::Bytes::new(), bucket_cell::bucket::PutMode::Create)
        .await
        .unwrap();
    let reference = layout::ephemeral_reference(origin.parent, origin.at, incarnation, child);
    let _ = bucket
        .put(&reference, bytes::Bytes::new(), bucket_cell::bucket::PutMode::Create)
        .await
        .unwrap();
}

mod handoff {
    use super::*;
    use bucket_cell::bucket::{ByteRange, Error, Listing, Meta, Object, Page, PutMode, Version};

    #[derive(Clone, Copy)]
    enum Transfer {
        Migrate,
        Promote,
        MirrorPinToFork { child: CellId, run: u64 },
    }

    struct Pages {
        inner: Arc<Direct>,
        origin: Origin,
        split: String,
        transfer: Transfer,
    }

    impl Bucket for Pages {
        async fn list(&self, prefix: &str) -> Result<Vec<Meta>, Error> {
            let mut first = self.inner.list(prefix).await?;
            let o = self.origin;
            let (old, mirror_handoff) = match self.transfer {
                Transfer::Migrate | Transfer::Promote => {
                    (layout::ephemeral_reference(o.parent, o.at, 42, test_cell(4)), None)
                }
                Transfer::MirrorPinToFork { child, run } => {
                    (layout::pin(o.parent, o.at, run), Some(child))
                }
            };
            if prefix == self.split && first.iter().any(|m| m.key == old) {
                first.retain(|m| m.key != old);
                match self.transfer {
                    Transfer::Migrate => {
                        super::put_legacy_ephemeral_ref(&*self.inner, o, 41, test_cell(4)).await;
                        lifecycle::unrefer_ephemeral(&*self.inner, o, 42, test_cell(4))
                            .await
                            .unwrap();
                    }
                    Transfer::Promote => {
                        let child = test_cell(4);
                        let ref_key = layout::reference(o.parent, o.at, child);
                        let format =
                            layout::format_for_storage(self.inner.ratchet().storage()).unwrap();
                        let bytes = layout::encode(&layout::Reference::of_format(99, format));
                        self.inner
                            .put(&ref_key, bytes::Bytes::from(bytes), PutMode::Create)
                            .await
                            .unwrap();
                        lifecycle::unrefer_ephemeral(&*self.inner, o, 42, child).await.unwrap();
                    }
                    Transfer::MirrorPinToFork { .. } => {
                        let child = mirror_handoff.unwrap();
                        let ref_key = layout::reference(o.parent, o.at, child);
                        let format =
                            layout::format_for_storage(self.inner.ratchet().storage()).unwrap();
                        let bytes = layout::encode(&layout::Reference::of_format(1, format));
                        self.inner
                            .put(&ref_key, bytes::Bytes::from(bytes), PutMode::Create)
                            .await
                            .unwrap();
                        self.inner.delete(&old).await.unwrap();
                    }
                }
                first.extend(self.inner.list(prefix).await?.into_iter().filter(|m| m.key == old));
            }
            Ok(first)
        }

        async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, Error> {
            self.inner.list_delimited(prefix, page).await
        }

        async fn get(&self, key: &str) -> Result<Object, Error> {
            self.inner.get(key).await
        }

        async fn head(&self, key: &str) -> Result<Meta, Error> {
            self.inner.head(key).await
        }

        async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, Error> {
            self.inner.get_range(key, range).await
        }

        async fn put(
            &self,
            key: &str,
            bytes: bytes::Bytes,
            mode: PutMode,
        ) -> Result<Version, Error> {
            self.inner.put(key, bytes, mode).await
        }

        async fn delete(&self, key: &str) -> Result<(), Error> {
            self.inner.delete(key).await
        }

        fn now(&self) -> u64 {
            self.inner.now()
        }

        async fn stopping(&self) {
            self.inner.stopping().await
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
    }

    async fn setup_with_writer(relist: bool, transfer: Transfer) -> (Writer<Direct>, Pages) {
        let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
        let inner = Arc::new(Direct(sim.clone()));
        let cell = test_cell(1);
        let (writer, origin) = image(&inner, cell, &[VERSION]).await;
        super::put_legacy_ephemeral_ref(&*inner, origin, 42, test_cell(4)).await;
        let pin_at = if relist { origin.at } else { origin.at + 1 };
        reader_pin::ReaderPin::acquire(&*inner, cell, pin_at).await.unwrap();
        sim.advance(reader_pin::PIN_STALE + 1);
        writer.drop_versions(&BTreeSet::from([VERSION])).await.unwrap();
        let split = if relist { layout::origin(cell, origin.at) } else { layout::references(cell) };
        (writer, Pages { inner, origin, split, transfer })
    }

    async fn setup(relist: bool, transfer: Transfer) -> Pages {
        setup_with_writer(relist, transfer).await.1
    }

    #[test]
    fn stale_pin_relist_preserves_migrating_origin() {
        block_on(async {
            let pages = setup(true, Transfer::Migrate).await;
            let cell = pages.origin.parent;
            let checkpoint = pages
                .inner
                .0
                .keys()
                .into_iter()
                .find(|key| {
                    matches!(layout::kind(key), layout::Kind::Checkpoint { segment, .. }
                    if segment == pages.origin.at)
                })
                .unwrap();
            bucket_cell::collector::collect_cell(&pages, cell, 81).await.unwrap();
            assert!(pages.inner.0.keys().contains(&checkpoint), "lost {checkpoint}");
            // A new pass must still recover the origin through its surviving reference.
            bucket_cell::collector::collect_cell(&*pages.inner, cell, 82).await.unwrap();
        });
    }

    #[test]
    fn stale_pin_relist_preserves_promoting_origin() {
        block_on(async {
            let pages = setup(true, Transfer::Promote).await;
            let cell = pages.origin.parent;
            let checkpoint = pages
                .inner
                .0
                .keys()
                .into_iter()
                .find(|key| {
                    matches!(layout::kind(key), layout::Kind::Checkpoint { segment, .. }
                    if segment == pages.origin.at)
                })
                .unwrap();
            bucket_cell::collector::collect_cell(&pages, cell, 81).await.unwrap();
            assert!(pages.inner.0.keys().contains(&checkpoint), "lost {checkpoint}");
            bucket_cell::collector::collect_cell(&*pages.inner, cell, 82).await.unwrap();
        });
    }

    #[test]
    fn referenced_at_includes_pins_and_unrecognized_keepers() {
        block_on(async {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let bucket = Direct(sim);
            let cell = test_cell(1);
            reader_pin::ReaderPin::acquire(&bucket, cell, 1).await.unwrap();
            let unknown = format!("{}future", layout::origin(cell, 2));
            bucket.put(&unknown, bytes::Bytes::new(), PutMode::Create).await.unwrap();
            let held = bucket_cell::cleanup::list_refs(&bucket, cell).await.unwrap().ats;
            assert_eq!(held, BTreeSet::from([1, 2]));
        });
    }

    #[test]
    fn referenced_at_includes_migrating_origin() {
        block_on(async {
            let pages = setup(false, Transfer::Migrate).await;
            let held =
                bucket_cell::cleanup::list_refs(&pages, pages.origin.parent).await.unwrap().ats;
            assert!(held.contains(&pages.origin.at));
        });
    }

    /// Board 18874 / TLA+ rule `writerPrefixes`: a writer inline cleanup round over a paged
    /// `<C>refs/` listing must list by delimiter so a concurrent ephemeral migration or promotion
    /// across pages never hides the origin and deletes its checkpoint or data.
    #[test]
    fn writer_inline_cleanup_preserves_migrating_and_promoting_origins() {
        block_on(async {
            for transfer in [Transfer::Migrate, Transfer::Promote] {
                let (writer, pages) = setup_with_writer(false, transfer).await;
                let cell = pages.origin.parent;
                let checkpoint = pages
                    .inner
                    .0
                    .keys()
                    .into_iter()
                    .find(|key| {
                        matches!(layout::kind(key), layout::Kind::Checkpoint { segment, .. }
                            if segment == pages.origin.at)
                    })
                    .unwrap();
                let snapshot = writer.cleanup_snapshot().expect("writer state is counted");
                assert!(snapshot.has_potential_doomed(cell));
                let listed = bucket_cell::cleanup::list_refs(&pages, cell).await.unwrap();
                assert!(
                    listed.unrecognized.is_none(),
                    "unexpected unrecognized ref: {:?}",
                    listed.unrecognized
                );
                let mut keep_ats = listed.ats;
                keep_ats.extend(snapshot.counted.head.versions.iter().map(|v| v.at));
                let mut origins = BTreeMap::new();
                for at in keep_ats {
                    let keep = bucket_cell::cleanup::recover_origin(
                        &pages,
                        &writer,
                        &snapshot.counted.head,
                        at,
                    )
                    .await
                    .unwrap();
                    origins.insert(at, Arc::new(keep));
                }
                bucket_cell::cleanup::delete_doomed(&pages, &writer, &snapshot, &origins).await;
                assert!(
                    pages.inner.0.keys().contains(&checkpoint),
                    "writer inline cleanup deleted live origin checkpoint {checkpoint}"
                );
                let recovered =
                    bucket_cell::recover(&*pages.inner, test_cell(4), Some(pages.origin))
                        .await
                        .unwrap();
                assert_eq!(recovered.state.extents.len(), 4);
            }
        });
    }

    // Storage v11: collector::abandon trusts `<child>head` alone. When a pending `Transfer`
    // names a live target incarnation (42), decommissioning the source (10) must preserve
    // `<child>head`; only once BOTH 10 and 42 are decommissioned may GC abandon it.
    #[test]
    fn abandon_promotion_preserves_migrating_ephemeral_child() {
        block_on(async {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let inner = Arc::new(Direct(sim));
            let parent = test_cell(1);
            let child = test_cell(4);
            let (_, origin) = image(&inner, parent, &[VERSION]).await;
            lifecycle::fork_ephemeral(
                &*inner,
                child,
                VERSION,
                origin,
                99,
                bucket_cell::cell::Kind::Disk,
                (10, bucket_cell::keys::Parents::Held(&bucket_cell::keys::Ring::keyless())),
            )
            .await
            .unwrap();
            let keys = lifecycle::PromoteKeys {
                owner: 99,
                kek: None,
                deks: Vec::new(),
                inherited: Vec::new(),
            };
            lifecycle::promote_ephemeral(
                &*inner,
                child,
                bucket_cell::cell::Kind::Disk,
                Some(origin),
                10,
                &keys,
            )
            .await
            .unwrap();
            // Prepare a pending handover from 10 -> 42 in `<child>head`.
            let held = bucket_cell::head::read(&*inner, child)
                .await
                .unwrap()
                .into_held()
                .unwrap()
                .unwrap();
            bucket_cell::head::handover::prepare(
                &*inner,
                [0x55; 16],
                &[bucket_cell::head::handover::Member {
                    cell: child,
                    source: held,
                    holder: 42,
                    token: 0,
                    wal: None,
                }],
            )
            .await
            .unwrap();
            lifecycle::decommission(&*inner, &BTreeSet::from([0]), 10, 100).await.unwrap();
            bucket_cell::collector::collect_cell(&*inner, child, 81).await.unwrap();
            let head = bucket_cell::head::get(&*inner, child).await.unwrap().unwrap();
            assert!(
                !head.deleted(),
                "live migrating child {child}'s head was abandoned while target 42 is live"
            );
            // Once target 42 is ALSO decommissioned, collector abandons the stranded head.
            lifecycle::decommission(&*inner, &BTreeSet::from([0]), 42, 100).await.unwrap();
            bucket_cell::collector::collect_cell(&*inner, child, 82).await.unwrap();
            let head = bucket_cell::head::get(&*inner, child).await.unwrap();
            assert!(
                head.as_ref().is_none_or(|h| h.deleted()),
                "head with both source 10 and target 42 decommissioned was not abandoned: {head:?}"
            );
        });
    }

    // Board 18894: collector::has_references flat-lists <child>/refs/<at>/ per delimiter prefix
    // and ignores empty listings; a migrating or promoting ephemeral grandchild across pages hides
    // itself, letting collect_copy retire the deleted child's mirror reference and delete the copy.
    #[test]
    fn has_references_preserves_migrating_and_promoting_grandchild() {
        block_on(async {
            for transfer in [Transfer::Migrate, Transfer::Promote] {
                let sim =
                    SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Arc::new(Direct(sim.clone()));
                let own = Arc::new(Direct(sim.at(2).own()));
                let parent = test_cell((1 << 48) | 1);
                let child = test_cell((2 << 48) | 2);
                let grandchild = test_cell(4);
                let (_, origin_p) = image(&bucket, parent, &[VERSION]).await;
                testing::fork_version(&*bucket, child, VERSION, origin_p, 17).await.unwrap();
                let mirrored = bucket_cell::mirror::mirror(&*bucket, &*own, 2, parent, origin_p.at)
                    .await
                    .unwrap();
                assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
                let child_writer = Writer::open(bucket.clone(), child, 22, 2).await.unwrap();
                let at_c = testing::versioned_by(&child_writer, Vec::new(), 12).await;
                child_writer.state_now().await.unwrap();
                let origin_c = Origin { parent: child, at: at_c, epoch: child_writer.epoch() };
                super::put_legacy_ephemeral_ref(&*bucket, origin_c, 42, grandchild).await;
                drop(child_writer);
                lifecycle::delete(&*bucket, parent, 25, 3).await.unwrap();
                lifecycle::delete(&*bucket, child, 26, 4).await.unwrap();
                let pages = Pages {
                    inner: Arc::clone(&bucket),
                    origin: origin_c,
                    split: layout::origin(child, origin_c.at),
                    transfer,
                };
                Collector::new().collect_copy(&pages, &*own, 2, parent).await.unwrap();
                let child_ref = layout::reference(parent, origin_p.at, child);
                assert!(
                    own.0.keys().contains(&child_ref),
                    "collect_copy retired deleted child's mirror ref {child_ref} under live grandchild handoff"
                );
                let marker = layout::mirror(parent, origin_p.at);
                assert!(
                    own.0.keys().contains(&marker),
                    "collect_copy deleted mirror copy marker {marker} under live grandchild handoff"
                );
            }
        });
    }

    // Board 18894: collector::needing flat-lists <parent>/refs/<at>/ when an origin's state is
    // lost; a migrating or promoting keeper across pages returns empty so needing returns Ok(None),
    // letting the pass treat the lost origin as satisfied and delete remaining objects.
    #[test]
    fn needing_preserves_migrating_and_promoting_keeper_on_lost_origin() {
        block_on(async {
            for transfer in [Transfer::Migrate, Transfer::Promote] {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim.clone()));
                let parent = test_cell(1);
                let child = test_cell(4);
                lifecycle::delete(&*inner, parent, 1, 1).await.unwrap();
                let segment = layout::flat::segment(parent, 0, 1);
                inner
                    .put(&segment, bytes::Bytes::from_static(&[1]), PutMode::Create)
                    .await
                    .unwrap();
                let origin = Origin { parent, at: 1, epoch: 1 };
                super::put_legacy_ephemeral_ref(&*inner, origin, 42, child).await;
                let pages = Pages {
                    inner: Arc::clone(&inner),
                    origin,
                    split: layout::origin(parent, origin.at),
                    transfer,
                };
                let result = bucket_cell::collector::collect_cell(&pages, parent, 81).await;
                assert!(
                    matches!(result, Err(bucket_cell::Error::Lost(_))),
                    "expected Error::Lost for lost origin under live handoff, got {result:?}"
                );
                assert!(
                    inner.0.keys().contains(&segment),
                    "collector deleted {segment} while lost origin had a live handoff"
                );
            }
        });
    }

    // Board 19163: an origin whose state is lost, referred to only by children that hold nothing
    // (a fork never made, live or given up on; a deleted clone nothing reads through), is lost to
    // no one. Its cell's pass reports no loss and leaves the cell whole, the references theirs to
    // retire; any child that may live on the origin, or any other keeper beside them, and it is
    // lost as before. A reference its child's pass retired already, written again since, no pass
    // of the child's comes back for: the cell's own pass deletes it, stale, awaiting nothing
    // (review 1519 finding 6428).
    #[test]
    fn lost_origin_only_children_holding_nothing_refer_to_is_left_whole() {
        use bucket_cell::record::Made;

        async fn put_head(bucket: &Direct, child: CellId, made: Made, deleted: bool) {
            let mut record = layout::Record::of(&layout::Head::of(made, 1));
            if deleted {
                record.epoch = layout::Head::FINAL;
                record.token = u64::MAX;
            }
            record.paths_from = 1;
            let (_, bytes) = record.encode_for_storage(bucket.ratchet().storage()).unwrap();
            bucket.put(&layout::head(child), bytes.into(), PutMode::Create).await.unwrap();
        }

        block_on(async {
            let parent = test_cell(1);
            let origin = Origin { parent, at: 1, epoch: 1 };
            let forking = Made::Forking { origin, version: 7 };
            let grandchild = layout::reference(test_cell(4), 2, test_cell(5));
            let pin = layout::reader_pin(parent, origin.at, 11);
            let mark = layout::retired(parent, origin.at, test_cell(4));
            #[derive(Clone, Copy, Debug, PartialEq)]
            enum Pass {
                /// It leaves its cell whole, reporting no loss.
                Whole,
                /// It reports the origin lost, its cell whole.
                Lost,
                /// It deletes the reference, stale, and nothing else.
                Retires,
            }
            // Each case: the child's head, whether deleted; a key written beside; what the pass
            // does.
            let cases: [(&str, Made, bool, Option<&str>, Pass); 7] = [
                ("a fork given up on", forking, true, None, Pass::Whole),
                ("a fork being made", forking, false, None, Pass::Whole),
                ("a deleted clone", Made::Clone(origin), true, None, Pass::Whole),
                (
                    "a deleted clone read through",
                    Made::Clone(origin),
                    true,
                    Some(&grandchild),
                    Pass::Lost,
                ),
                ("a live clone", Made::Clone(origin), false, None, Pass::Lost),
                ("a fork given up on beside a reader", forking, true, Some(&pin), Pass::Lost),
                (
                    "a fork given up on, retired, written again",
                    forking,
                    true,
                    Some(&mark),
                    Pass::Retires,
                ),
            ];
            for (case, made, deleted, beside, pass) in cases {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Direct(sim.clone());
                let child = test_cell(4);
                lifecycle::delete(&bucket, parent, 1, 1).await.unwrap();
                let segment = layout::flat::segment(parent, 0, 1);
                bucket
                    .put(&segment, bytes::Bytes::from_static(&[1]), PutMode::Create)
                    .await
                    .unwrap();
                put_head(&bucket, child, made, deleted).await;
                let reference = layout::reference(parent, origin.at, child);
                bucket.put(&reference, bytes::Bytes::new(), PutMode::Create).await.unwrap();
                if let Some(beside) = beside {
                    bucket.put(beside, bytes::Bytes::new(), PutMode::Create).await.unwrap();
                }
                let mut before: BTreeSet<String> = bucket.0.keys().into_iter().collect();
                let result = bucket_cell::collector::collect_cell(&bucket, parent, 81).await;
                match (pass, result) {
                    (Pass::Lost, Err(bucket_cell::Error::Lost(_))) => {}
                    (Pass::Whole, Ok(report)) => assert_eq!(
                        (report.skipped, report.deleted, report.retired),
                        (1, 0, 0),
                        "{case}: {report:?}"
                    ),
                    (Pass::Retires, Ok(report)) => {
                        assert_eq!(
                            (report.skipped, report.deleted, report.retired),
                            (0, 0, 1),
                            "{case}: {report:?}"
                        );
                        assert!(before.remove(&reference), "{case}: {reference} was there");
                    }
                    (_, result) => panic!("{case}: {pass:?}, the pass {result:?}"),
                }
                let after: BTreeSet<String> = bucket
                    .0
                    .keys()
                    .into_iter()
                    .filter(|key| *key != layout::collector_lease(parent))
                    .collect();
                assert_eq!(after, before, "{case}: the pass deleted nothing else");
                match pass {
                    Pass::Lost => continue,
                    // The child's pass having retired its reference, the parent's goes on.
                    Pass::Whole => bucket.delete(&reference).await.unwrap(),
                    Pass::Retires => {}
                }
                bucket_cell::collector::collect_cell(&bucket, parent, 82).await.unwrap();
                assert!(!bucket.0.keys().contains(&segment), "{case}: {segment} collected");
            }
        });
    }

    // Collector::collect_copy flat-lists own under cell.prefix() to decide whether a copy is
    // unreferenced; a mirror pin -> fork reference handoff (mirror::refer_here + pin release) or
    // ephemeral migration across pages hides the holder and deletes the entire mirror copy and its
    // holds in bucket A.
    #[test]
    fn collect_copy_preserves_copy_during_mirror_pin_and_ephemeral_handoffs() {
        block_on(async {
            let parent = test_cell((1 << 48) | 1);
            let child = test_cell((2 << 48) | 4);

            // Case 1: mirror pin (`mirror-pins/<run>`) handing off to fork reference (`<child>`).
            {
                let sim =
                    SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Arc::new(Direct(sim.clone()));
                let own = Arc::new(Direct(sim.at(2).own()));
                let (_, origin) = image(&bucket, parent, &[VERSION]).await;
                testing::fork_version(&*bucket, child, VERSION, origin, 17).await.unwrap();
                let mirrored = bucket_cell::mirror::mirror(&*bucket, &*own, 2, parent, origin.at)
                    .await
                    .unwrap();
                assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
                // Replace the fork ref in `own` with an active mirror pin so Pages simulates
                // `refer_here` writing `<child>` behind the cursor and releasing the pin ahead.
                let ref_key = layout::reference(parent, origin.at, child);
                own.delete(&ref_key).await.unwrap();
                let pin_key = layout::pin(parent, origin.at, 77);
                own.put(&pin_key, bytes::Bytes::new(), PutMode::Create).await.unwrap();
                lifecycle::delete(&*bucket, parent, 25, 3).await.unwrap();
                let pages = Pages {
                    inner: Arc::clone(&own),
                    origin,
                    split: parent.prefix(),
                    transfer: Transfer::MirrorPinToFork { child, run: 77 },
                };
                Collector::new().collect_copy(&*bucket, &pages, 2, parent).await.unwrap();
                let marker = layout::mirror(parent, origin.at);
                assert!(
                    own.0.keys().contains(&marker),
                    "collect_copy deleted mirror copy marker {marker} during mirror-pin -> fork handoff"
                );
                let holds = bucket.list(&layout::holds(parent, origin.at, 2)).await.unwrap();
                assert!(
                    !holds.is_empty(),
                    "collect_copy deleted mirror holds in parent bucket during mirror-pin -> fork handoff"
                );
            }

            // Case 2: ephemeral migration (`42 -> 41`) in `own`.
            {
                let sim =
                    SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Arc::new(Direct(sim.clone()));
                let own = Arc::new(Direct(sim.at(2).own()));
                let (_, origin) = image(&bucket, parent, &[VERSION]).await;
                let mirrored = bucket_cell::mirror::mirror(&*bucket, &*own, 2, parent, origin.at)
                    .await
                    .unwrap();
                assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
                let eph = layout::ephemeral_reference(parent, origin.at, 42, test_cell(4));
                own.put(&eph, bytes::Bytes::new(), PutMode::Create).await.unwrap();
                lifecycle::delete(&*bucket, parent, 25, 3).await.unwrap();
                let pages = Pages {
                    inner: Arc::clone(&own),
                    origin,
                    split: parent.prefix(),
                    transfer: Transfer::Migrate,
                };
                Collector::new().collect_copy(&*bucket, &pages, 2, parent).await.unwrap();
                let marker = layout::mirror(parent, origin.at);
                assert!(
                    own.0.keys().contains(&marker),
                    "collect_copy deleted mirror copy marker {marker} during ephemeral migration"
                );
            }
        });
    }

    /// Blind-spot closure (boards 18881, 18894): a small-page bucket fake that paginates EVERY
    /// `list` and EVERY `list_delimited` at `page_size` entries per page (re-querying the live
    /// store after the cursor key on each page) and executes queued concurrent handoffs whenever
    /// any listing's cursor advances between `new_key` and `old_key` — without hard-coding a
    /// target prefix or synthetically stripping keys.
    struct PagedBucket {
        inner: Arc<Direct>,
        page_size: usize,
        handoffs: std::sync::Mutex<std::collections::VecDeque<PagedHandoff>>,
    }

    enum PagedHandoff {
        /// Migrates ephemeral `child` at `origin` from `from_inc` to `to_inc` (`to_inc < from_inc`).
        Migrate { origin: Origin, child: CellId, from_inc: u64, to_inc: u64 },
        /// Replaces mirror pin `(origin, run)` in `inner` with fork reference `child`.
        MirrorPinToFork { origin: Origin, child: CellId, run: u64 },
    }

    impl PagedHandoff {
        fn old_key(&self) -> String {
            match *self {
                Self::Migrate { origin, child, from_inc, .. } => {
                    layout::ephemeral_reference(origin.parent, origin.at, from_inc, child)
                }
                Self::MirrorPinToFork { origin, run, .. } => {
                    layout::pin(origin.parent, origin.at, run)
                }
            }
        }

        fn new_key(&self) -> String {
            match *self {
                Self::Migrate { origin, child, to_inc, .. } => {
                    layout::ephemeral_reference(origin.parent, origin.at, to_inc, child)
                }
                Self::MirrorPinToFork { origin, child, .. } => {
                    layout::reference(origin.parent, origin.at, child)
                }
            }
        }

        async fn run(self, inner: &Direct) {
            match self {
                Self::Migrate { origin, child, from_inc, to_inc } => {
                    super::put_legacy_ephemeral_ref(inner, origin, to_inc, child).await;
                    lifecycle::unrefer_ephemeral(inner, origin, from_inc, child).await.unwrap();
                }
                Self::MirrorPinToFork { origin, child, run } => {
                    let ref_key = layout::reference(origin.parent, origin.at, child);
                    let format = layout::format_for_storage(inner.ratchet().storage()).unwrap();
                    let bytes = layout::encode(&layout::Reference::of_format(1, format));
                    inner.put(&ref_key, bytes::Bytes::from(bytes), PutMode::Create).await.unwrap();
                    inner.delete(&layout::pin(origin.parent, origin.at, run)).await.unwrap();
                }
            }
        }
    }

    impl PagedBucket {
        fn new(
            inner: Arc<Direct>,
            page_size: usize,
            handoffs: impl IntoIterator<Item = PagedHandoff>,
        ) -> Self {
            Self {
                inner,
                page_size: page_size.max(1),
                handoffs: std::sync::Mutex::new(handoffs.into_iter().collect()),
            }
        }

        async fn maybe_handoff(&self, cursor: &str) {
            let fire = {
                let mut queue = self.handoffs.lock().unwrap();
                let should_fire = queue.front().is_some_and(|h| {
                    let new_k = h.new_key();
                    let old_k = h.old_key();
                    cursor >= new_k.as_str() && cursor < old_k.as_str()
                });
                if should_fire { queue.pop_front() } else { None }
            };
            if let Some(handoff) = fire {
                handoff.run(&self.inner).await;
            }
        }
    }

    impl Bucket for PagedBucket {
        async fn list(&self, prefix: &str) -> Result<Vec<Meta>, Error> {
            let mut out = Vec::new();
            let mut after: Option<String> = None;
            loop {
                let mut page: Vec<Meta> = self
                    .inner
                    .list(prefix)
                    .await?
                    .into_iter()
                    .filter(|m| after.as_deref().is_none_or(|a| m.key.as_str() > a))
                    .collect();
                page.sort_by(|a, b| a.key.cmp(&b.key));
                let truncated = page.len() > self.page_size;
                page.truncate(self.page_size);
                let last = page.last().map(|m| m.key.clone());
                out.extend(page);
                if !truncated {
                    break;
                }
                let cursor = last.unwrap();
                self.maybe_handoff(&cursor).await;
                after = Some(cursor);
            }
            Ok(out)
        }

        async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, Error> {
            let capped = Page { after: page.after, max: page.max.min(self.page_size).max(1) };
            let listing = self.inner.list_delimited(prefix, capped).await?;
            if let Some(cursor) = listing.next.as_deref() {
                self.maybe_handoff(cursor).await;
            }
            Ok(listing)
        }

        async fn get(&self, key: &str) -> Result<Object, Error> {
            self.inner.get(key).await
        }

        async fn head(&self, key: &str) -> Result<Meta, Error> {
            self.inner.head(key).await
        }

        async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, Error> {
            self.inner.get_range(key, range).await
        }

        async fn put(
            &self,
            key: &str,
            bytes: bytes::Bytes,
            mode: PutMode,
        ) -> Result<Version, Error> {
            self.inner.put(key, bytes, mode).await
        }

        async fn delete(&self, key: &str) -> Result<(), Error> {
            self.inner.delete(key).await
        }

        fn now(&self) -> u64 {
            self.inner.now()
        }

        async fn stopping(&self) {
            self.inner.stopping().await
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
    }

    #[test]
    fn small_page_bucket_preserves_handoffs_across_all_paths() {
        block_on(async {
            // 1. Stale pin + multi-page refs/<at>/ listing: two queued migrations (44 -> 42 during
            // passed::list, then 42 -> 40 if active_referenced were to flat-list refs/<at>/) with
            // unretired decommissioned refs 43 and 41 in between (`most = 0` leaves them on disk).
            {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim.clone()));
                let cell = test_cell(1);
                let child = test_cell(4);
                let (writer, origin) = image(&inner, cell, &[VERSION]).await;
                super::put_legacy_ephemeral_ref(&*inner, origin, 41, test_cell(9)).await;
                super::put_legacy_ephemeral_ref(&*inner, origin, 43, test_cell(9)).await;
                super::put_legacy_ephemeral_ref(&*inner, origin, 44, child).await;
                lifecycle::decommission(&*inner, &BTreeSet::from([0]), 41, 0).await.unwrap();
                lifecycle::decommission(&*inner, &BTreeSet::from([0]), 43, 0).await.unwrap();
                reader_pin::ReaderPin::acquire(&*inner, cell, origin.at).await.unwrap();
                reader_pin::ReaderPin::acquire(&*inner, cell, origin.at + 1).await.unwrap();
                sim.advance(reader_pin::PIN_STALE + 1);
                writer.drop_versions(&BTreeSet::from([VERSION])).await.unwrap();
                let checkpoint = inner
                    .0
                    .keys()
                    .into_iter()
                    .find(|key| {
                        matches!(layout::kind(key), layout::Kind::Checkpoint { segment, .. }
                            if segment == origin.at)
                    })
                    .unwrap();
                let paged = PagedBucket::new(
                    Arc::clone(&inner),
                    1,
                    [
                        PagedHandoff::Migrate { origin, child, from_inc: 44, to_inc: 42 },
                        PagedHandoff::Migrate { origin, child, from_inc: 42, to_inc: 40 },
                    ],
                );
                bucket_cell::collector::collect_cell(&paged, cell, 81).await.unwrap();
                assert!(
                    inner.0.keys().contains(&checkpoint),
                    "lost {checkpoint} under 1-key pages"
                );
                bucket_cell::collector::collect_cell(&*inner, cell, 82).await.unwrap();
            }

            // 2. Abandon ephemeral head under 1-key pages: pending transfer to live target 42
            // protects `<child>head` when source 10 is decommissioned.
            {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim));
                let parent = test_cell(1);
                let child = test_cell(4);
                let (_, origin) = image(&inner, parent, &[VERSION]).await;
                lifecycle::fork_ephemeral(
                    &*inner,
                    child,
                    VERSION,
                    origin,
                    99,
                    bucket_cell::cell::Kind::Disk,
                    (10, bucket_cell::keys::Parents::Held(&bucket_cell::keys::Ring::keyless())),
                )
                .await
                .unwrap();
                let held = bucket_cell::head::read(&*inner, child)
                    .await
                    .unwrap()
                    .into_held()
                    .unwrap()
                    .unwrap();
                bucket_cell::head::handover::prepare(
                    &*inner,
                    [0x66; 16],
                    &[bucket_cell::head::handover::Member {
                        cell: child,
                        source: held,
                        holder: 42,
                        token: 0,
                        wal: None,
                    }],
                )
                .await
                .unwrap();
                lifecycle::decommission(&*inner, &BTreeSet::from([0]), 10, 100).await.unwrap();
                let paged = PagedBucket::new(Arc::clone(&inner), 1, []);
                bucket_cell::collector::collect_cell(&paged, child, 81).await.unwrap();
                let head = bucket_cell::head::get(&*inner, child).await.unwrap().unwrap();
                assert!(!head.deleted(), "abandon deleted live migrating child under 1-key pages");
            }

            // 3. collect_copy under 1-key pages: a deleted child's fork ref sorts between the
            // live child's fork ref (new_key) and mirror-pins/77 (old_key). A flat listing splits
            // at the deleted child's ref, misses both the new fork ref and the released pin, retires
            // the deleted child's ref, and deletes the mirror copy.
            {
                let sim =
                    SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Arc::new(Direct(sim.clone()));
                let own = Arc::new(Direct(sim.at(2).own()));
                let parent = test_cell((1 << 48) | 1);
                let child = test_cell((2 << 48) | 4);
                let dead_child = test_cell((2 << 48) | 9);
                let (_, origin) = image(&bucket, parent, &[VERSION]).await;
                testing::fork_version(&*bucket, child, VERSION, origin, 17).await.unwrap();
                testing::fork_version(&*bucket, dead_child, VERSION, origin, 18).await.unwrap();
                let mirrored = bucket_cell::mirror::mirror(&*bucket, &*own, 2, parent, origin.at)
                    .await
                    .unwrap();
                assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
                let ref_key = layout::reference(parent, origin.at, child);
                own.delete(&ref_key).await.unwrap();
                let pin_key = layout::pin(parent, origin.at, 77);
                own.put(&pin_key, bytes::Bytes::new(), PutMode::Create).await.unwrap();
                lifecycle::delete(&*bucket, dead_child, 24, 2).await.unwrap();
                lifecycle::delete(&*bucket, parent, 25, 3).await.unwrap();
                let paged_own = PagedBucket::new(
                    Arc::clone(&own),
                    1,
                    [PagedHandoff::MirrorPinToFork { origin, child, run: 77 }],
                );
                Collector::new().collect_copy(&*bucket, &paged_own, 2, parent).await.unwrap();
                let marker = layout::mirror(parent, origin.at);
                assert!(
                    own.0.keys().contains(&marker),
                    "collect_copy deleted mirror copy marker under 1-key pages"
                );
            }

            // 4. Lost origin (`needing`) under 1-key pages: two queued migrations (44 -> 42 during
            // passed::list, 42 -> 40 if needing were to flat-list refs/<at>/); pass 1 retires only
            // dead keepers without deleting data, and pass 2 returns Error::Lost preserving segment.
            {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim));
                let parent = test_cell(1);
                let child = test_cell(4);
                lifecycle::delete(&*inner, parent, 1, 1).await.unwrap();
                let segment = layout::flat::segment(parent, 0, 1);
                inner
                    .put(&segment, bytes::Bytes::from_static(&[1]), PutMode::Create)
                    .await
                    .unwrap();
                let origin = Origin { parent, at: 1, epoch: 1 };
                super::put_legacy_ephemeral_ref(&*inner, origin, 41, test_cell(9)).await;
                super::put_legacy_ephemeral_ref(&*inner, origin, 43, test_cell(9)).await;
                super::put_legacy_ephemeral_ref(&*inner, origin, 44, child).await;
                lifecycle::decommission(&*inner, &BTreeSet::from([0]), 41, 0).await.unwrap();
                lifecycle::decommission(&*inner, &BTreeSet::from([0]), 43, 0).await.unwrap();
                let paged = PagedBucket::new(
                    Arc::clone(&inner),
                    1,
                    [
                        PagedHandoff::Migrate { origin, child, from_inc: 44, to_inc: 42 },
                        PagedHandoff::Migrate { origin, child, from_inc: 42, to_inc: 40 },
                    ],
                );
                let _ = bucket_cell::collector::collect_cell(&paged, parent, 81).await;
                assert!(
                    inner.0.keys().contains(&segment),
                    "lost origin deleted {segment} on pass 1 under 1-key pages"
                );
                let result = bucket_cell::collector::collect_cell(&*inner, parent, 82).await;
                assert!(
                    matches!(result, Err(bucket_cell::Error::Lost(_))),
                    "expected Error::Lost on pass 2 under 1-key pages, got {result:?}"
                );
                assert!(
                    inner.0.keys().contains(&segment),
                    "lost origin deleted {segment} on pass 2 under 1-key pages"
                );
            }

            // 5. has_references under 1-key pages: deleted child holds a migrating grandchild
            // (42 -> 40) with an unretired decommissioned ref 41 in between.
            {
                let sim =
                    SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Arc::new(Direct(sim.clone()));
                let own = Arc::new(Direct(sim.at(2).own()));
                let parent = test_cell((1 << 48) | 1);
                let child = test_cell((2 << 48) | 2);
                let grandchild = test_cell(4);
                let (_, origin_p) = image(&bucket, parent, &[VERSION]).await;
                testing::fork_version(&*bucket, child, VERSION, origin_p, 17).await.unwrap();
                let mirrored = bucket_cell::mirror::mirror(&*bucket, &*own, 2, parent, origin_p.at)
                    .await
                    .unwrap();
                assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
                let child_writer = Writer::open(bucket.clone(), child, 22, 2).await.unwrap();
                let at_c = testing::versioned_by(&child_writer, Vec::new(), 12).await;
                child_writer.state_now().await.unwrap();
                let origin_c = Origin { parent: child, at: at_c, epoch: child_writer.epoch() };
                super::put_legacy_ephemeral_ref(&*bucket, origin_c, 41, test_cell(9)).await;
                super::put_legacy_ephemeral_ref(&*bucket, origin_c, 42, grandchild).await;
                lifecycle::decommission(&*bucket, &BTreeSet::from([2]), 41, 0).await.unwrap();
                drop(child_writer);
                lifecycle::delete(&*bucket, parent, 25, 3).await.unwrap();
                lifecycle::delete(&*bucket, child, 26, 4).await.unwrap();
                let paged_bucket = PagedBucket::new(
                    Arc::clone(&bucket),
                    1,
                    [PagedHandoff::Migrate {
                        origin: origin_c,
                        child: grandchild,
                        from_inc: 42,
                        to_inc: 40,
                    }],
                );
                Collector::new().collect_copy(&paged_bucket, &*own, 2, parent).await.unwrap();
                let child_ref = layout::reference(parent, origin_p.at, child);
                assert!(
                    own.0.keys().contains(&child_ref),
                    "collect_copy retired deleted child's mirror ref under 1-key pages"
                );
            }
        });
    }

    // Review #1467 finding 6291: a host crashes after staging promotion head + parent clone ref
    // and is decommissioned with no migration to another incarnation; child GC must abandon the
    // staged head and retire the clone ref so parent GC can reclaim the dropped version.
    #[test]
    fn abandon_promotion_reclaims_dead_staged_fork_and_parent_data() {
        block_on(async {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let inner = Arc::new(Direct(sim));
            let parent = test_cell(1);
            let child = test_cell(4);
            let (writer, origin) = image(&inner, parent, &[VERSION]).await;
            lifecycle::fork_ephemeral(
                &*inner,
                child,
                VERSION,
                origin,
                99,
                bucket_cell::cell::Kind::Disk,
                (10, bucket_cell::keys::Parents::Held(&bucket_cell::keys::Ring::keyless())),
            )
            .await
            .unwrap();
            let keys = lifecycle::PromoteKeys {
                owner: 99,
                kek: None,
                deks: Vec::new(),
                inherited: Vec::new(),
            };
            lifecycle::promote_ephemeral(
                &*inner,
                child,
                bucket_cell::cell::Kind::Disk,
                Some(origin),
                10,
                &keys,
            )
            .await
            .unwrap();
            lifecycle::decommission(&*inner, &BTreeSet::from([0]), 10, 100).await.unwrap();
            writer.drop_versions(&BTreeSet::from([VERSION])).await.unwrap();
            let checkpoint = inner
                .0
                .keys()
                .into_iter()
                .find(|key| {
                    matches!(layout::kind(key), layout::Kind::Checkpoint { segment, .. }
                        if segment == origin.at)
                })
                .unwrap();

            bucket_cell::collector::collect_cell(&*inner, child, 81).await.unwrap();
            let head = bucket_cell::head::get(&*inner, child).await.unwrap();
            assert!(
                head.as_ref().is_none_or(|h| h.deleted()),
                "dead staged promotion head was not abandoned: {head:?}"
            );
            let clone_ref = layout::reference(parent, origin.at, child);
            assert!(
                !inner.0.keys().contains(&clone_ref),
                "dead staged promotion clone ref {clone_ref} was not retired"
            );

            bucket_cell::collector::collect_cell(&*inner, parent, 82).await.unwrap();
            assert!(
                !inner.0.keys().contains(&checkpoint),
                "dropped parent checkpoint {checkpoint} stayed pinned after dead staged promotion"
            );
        });
    }

    // Review #1467 finding 6292: unrelated dead keepers must not suppress genuine live-cell
    // Error::Lost, and a zero deletion budget on a lost referred origin must return Error::Lost
    // rather than silently returning Ok(Report::default()).
    #[test]
    fn unrelated_dead_keeper_or_zero_budget_never_suppresses_lost() {
        block_on(async {
            // Case 1: live cell missing a required segment + unrelated expired reader pin on
            // another cut -> must return Err(Error::Lost).
            {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim.clone()));
                let cell = test_cell(1);
                let (_writer, origin) = image(&inner, cell, &[VERSION]).await;
                reader_pin::ReaderPin::acquire(&*inner, cell, origin.at + 10).await.unwrap();
                sim.advance(reader_pin::PIN_STALE + 1);
                // Delete both the live segment and checkpoint so `recover_live` genuinely fails
                // with `Error::Lost` (a checkpoint alone satisfies `recover_live`).
                for key in inner.0.keys() {
                    if matches!(
                        layout::kind(&key),
                        layout::Kind::Segment { .. } | layout::Kind::Checkpoint { .. }
                    ) {
                        inner.delete(&key).await.unwrap();
                    }
                }

                let result = bucket_cell::collector::collect_cell(&*inner, cell, 81).await;
                assert!(
                    matches!(result, Err(bucket_cell::Error::Lost(_))),
                    "live cell loss was suppressed by unrelated stale pin: {result:?}"
                );
            }

            // Case 2: lost referred origin + expired pin at that origin under zero deletion
            // budget -> must return Err(Error::Lost), never Ok(Report::default()).
            {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim.clone()));
                let parent = test_cell(1);
                lifecycle::delete(&*inner, parent, 1, 1).await.unwrap();
                let segment = layout::flat::segment(parent, 0, 1);
                inner
                    .put(&segment, bytes::Bytes::from_static(&[1]), PutMode::Create)
                    .await
                    .unwrap();
                reader_pin::ReaderPin::acquire(&*inner, parent, 1).await.unwrap();
                sim.advance(reader_pin::PIN_STALE + 1);

                let collector = Collector::new()
                    .budget(Some(Arc::new(bucket_cell::collector::Budget::new(Some(0), Some(0)))));
                let result = collector.collect_cell(&*inner, parent, 81).await;
                assert!(
                    matches!(result, Err(bucket_cell::Error::Lost(_))),
                    "zero deletion budget suppressed lost referred origin: {result:?}"
                );
            }
        });
    }

    // Review #1467 finding 6295: dead keepers on a mirrored copy (an unretired decommissioned
    // ephemeral reference or a lone expired reader pin in `own`) must be retired on pass 1 so
    // pass 2 reclaims the copy and its holds instead of pinning the copy indefinitely.
    #[test]
    fn collect_copy_reclaims_after_dead_ephemeral_and_stale_pin() {
        block_on(async {
            let parent = test_cell((1 << 48) | 1);

            // Case 1: unretired decommissioned ephemeral reference (`most = 0`) in `own`.
            {
                let sim =
                    SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Arc::new(Direct(sim.clone()));
                let own = Arc::new(Direct(sim.at(2).own()));
                let (_, origin) = image(&bucket, parent, &[VERSION]).await;
                let mirrored = bucket_cell::mirror::mirror(&*bucket, &*own, 2, parent, origin.at)
                    .await
                    .unwrap();
                assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
                let eph = layout::ephemeral_reference(parent, origin.at, 42, test_cell(4));
                let idx = layout::ephemeral_index(42, parent, origin.at, test_cell(4));
                own.put(&eph, bytes::Bytes::new(), PutMode::Create).await.unwrap();
                own.put(&idx, bytes::Bytes::new(), PutMode::Create).await.unwrap();
                lifecycle::decommission(&*own, &BTreeSet::from([1]), 42, 0).await.unwrap();
                lifecycle::delete(&*bucket, parent, 25, 3).await.unwrap();
                let before_left = testing::uncollected_copies(&*bucket, &*own, 2).await;
                assert!(
                    before_left.iter().any(|s| s.contains(&idx)),
                    "uncollected_copies must flag stray foreign ephemeral index {idx}: {before_left:?}"
                );

                Collector::new().collect_copy(&*bucket, &*own, 2, parent).await.unwrap();
                assert!(!own.0.keys().contains(&eph), "pass 1 did not retire dead ephemeral {eph}");
                assert!(
                    !own.0.keys().contains(&idx),
                    "pass 1 left dead ephemeral index {idx} in own"
                );
                Collector::new().collect_copy(&*bucket, &*own, 2, parent).await.unwrap();
                let marker = layout::mirror(parent, origin.at);
                assert!(
                    !own.0.keys().contains(&marker),
                    "pass 2 left mirror copy {marker} pinned after dead ephemeral retirement"
                );
                let holds = bucket.list(&layout::holds(parent, origin.at, 2)).await.unwrap();
                assert!(holds.is_empty(), "pass 2 left mirror holds in parent bucket: {holds:?}");
                let left = testing::uncollected_copies(&*bucket, &*own, 2).await;
                assert!(
                    left.is_empty(),
                    "uncollected_copies after dead ephemeral cleanup: {left:?}"
                );
            }

            // Case 2: lone expired reader pin in `own`.
            {
                let sim =
                    SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
                let bucket = Arc::new(Direct(sim.clone()));
                let own = Arc::new(Direct(sim.at(2).own()));
                let (_, origin) = image(&bucket, parent, &[VERSION]).await;
                let mirrored = bucket_cell::mirror::mirror(&*bucket, &*own, 2, parent, origin.at)
                    .await
                    .unwrap();
                assert!(matches!(mirrored, bucket_cell::mirror::Mirrored::Done { .. }));
                let pin = reader_pin::ReaderPin::acquire(&*own, parent, origin.at).await.unwrap();
                let pin_key = pin.key().to_owned();
                sim.advance(reader_pin::PIN_STALE + 1);
                lifecycle::delete(&*bucket, parent, 25, 3).await.unwrap();

                Collector::new().collect_copy(&*bucket, &*own, 2, parent).await.unwrap();
                assert!(
                    !own.0.keys().contains(&pin_key),
                    "pass 1 did not reap stale reader pin {pin_key} on mirror copy"
                );
                Collector::new().collect_copy(&*bucket, &*own, 2, parent).await.unwrap();
                let marker = layout::mirror(parent, origin.at);
                assert!(
                    !own.0.keys().contains(&marker),
                    "pass 2 left mirror copy {marker} pinned after stale reader pin reap"
                );
                let holds = bucket.list(&layout::holds(parent, origin.at, 2)).await.unwrap();
                assert!(holds.is_empty(), "pass 2 left mirror holds in parent bucket: {holds:?}");
            }
        });
    }

    // Storage v11: collector::abandon uses the exact pre-check version of `<child>head`. If
    // ownership migrates from 10 to live 42 after `read_pass_record` and before `abandon`'s CAS,
    // the pre-check version CAS fails with `Left::Reread` instead of clobbering live 42.
    #[test]
    fn abandon_promotion_preserves_head_when_listed_incarnation_decommissions_late() {
        struct MigrateOnDecommHead {
            inner: Arc<Direct>,
            trigger_tombstone: String,
            child: CellId,
            group: [u8; 16],
            fired: std::sync::atomic::AtomicBool,
        }

        impl Bucket for MigrateOnDecommHead {
            async fn list(&self, prefix: &str) -> Result<Vec<Meta>, Error> {
                self.inner.list(prefix).await
            }
            async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, Error> {
                self.inner.list_delimited(prefix, page).await
            }
            async fn get(&self, key: &str) -> Result<Object, Error> {
                self.inner.get(key).await
            }
            async fn head(&self, key: &str) -> Result<Meta, Error> {
                if key == self.trigger_tombstone
                    && !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    // Simulate concurrent handover completing to live incarnation 42 right before
                    // the collector's decommission check finishes.
                    let held = bucket_cell::head::read(&*self.inner, self.child)
                        .await
                        .unwrap()
                        .into_held()
                        .unwrap()
                        .unwrap();
                    bucket_cell::head::handover::prepare(
                        &*self.inner,
                        self.group,
                        &[bucket_cell::head::handover::Member {
                            cell: self.child,
                            source: held,
                            holder: 42,
                            token: 0,
                            wal: None,
                        }],
                    )
                    .await
                    .unwrap();
                    bucket_cell::head::handover::resolve_single(
                        &*self.inner,
                        self.child,
                        self.group,
                        layout::Decision::Accept,
                        10,
                        42,
                    )
                    .await
                    .unwrap();
                }
                self.inner.head(key).await
            }
            async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, Error> {
                self.inner.get_range(key, range).await
            }
            async fn put(
                &self,
                key: &str,
                bytes: bytes::Bytes,
                mode: PutMode,
            ) -> Result<Version, Error> {
                self.inner.put(key, bytes, mode).await
            }
            async fn delete(&self, key: &str) -> Result<(), Error> {
                self.inner.delete(key).await
            }
            fn now(&self) -> u64 {
                self.inner.now()
            }
            async fn stopping(&self) {
                self.inner.stopping().await
            }
            fn ratchet(&self) -> &formats::Ratchet {
                self.inner.ratchet()
            }
        }

        block_on(async {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let inner = Arc::new(Direct(sim));
            let parent = test_cell(1);
            let child = test_cell(4);
            let (_, origin) = image(&inner, parent, &[VERSION]).await;
            lifecycle::fork_ephemeral(
                &*inner,
                child,
                VERSION,
                origin,
                99,
                bucket_cell::cell::Kind::Disk,
                (10, bucket_cell::keys::Parents::Held(&bucket_cell::keys::Ring::keyless())),
            )
            .await
            .unwrap();
            let keys = lifecycle::PromoteKeys {
                owner: 99,
                kek: None,
                deks: Vec::new(),
                inherited: Vec::new(),
            };
            lifecycle::promote_ephemeral(
                &*inner,
                child,
                bucket_cell::cell::Kind::Disk,
                Some(origin),
                10,
                &keys,
            )
            .await
            .unwrap();
            lifecycle::decommission(&*inner, &BTreeSet::from([0]), 10, 100).await.unwrap();

            let wrapper = MigrateOnDecommHead {
                inner: Arc::clone(&inner),
                trigger_tombstone: layout::decommissioned(0, 10),
                child,
                group: [0x77; 16],
                fired: std::sync::atomic::AtomicBool::new(false),
            };
            let _ = bucket_cell::collector::collect_cell(&wrapper, child, 81).await;
            let head = bucket_cell::head::get(&*inner, child).await.unwrap().unwrap();
            assert!(
                !head.deleted() && head.promoting == Some(42),
                "concurrent handover to live 42 was clobbered by collector abandon: {head:?}"
            );
        });
    }

    // Review #1468 finding 6302: dry_run_cell must report the dead keepers that collect_cell
    // would retire on a lost referred origin rather than failing with Error::Lost.
    #[test]
    fn dry_run_matches_collect_on_lost_origin_with_dead_keeper() {
        block_on(async {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let inner = Arc::new(Direct(sim.clone()));
            let parent = test_cell(1);
            lifecycle::delete(&*inner, parent, 1, 1).await.unwrap();
            let segment = layout::flat::segment(parent, 0, 1);
            inner.put(&segment, bytes::Bytes::from_static(&[1]), PutMode::Create).await.unwrap();
            let pin = reader_pin::ReaderPin::acquire(&*inner, parent, 1).await.unwrap();
            let pin_key = pin.key().to_owned();
            sim.advance(reader_pin::PIN_STALE + 1);

            let dry = Collector::new().dry_run_cell(&*inner, parent).await.expect(
                "dry_run_cell should report dead keeper retirement rather than Error::Lost",
            );
            assert_eq!(dry.doomed.len(), 1);
            assert_eq!(dry.doomed[0].key, pin_key);
            assert!(inner.0.keys().contains(&pin_key), "dry_run_cell must not delete {pin_key}");
            assert!(inner.0.keys().contains(&segment), "dry_run_cell must not delete {segment}");
        });
    }

    // Point 1: parent lost at `at` with an unmarked fork reference of (a) a deleted child (both
    // sweep orders: child-then-parent and parent-then-child) and (b) a headless/orphan child.
    // Both must converge to a clean bucket with zero uncollected objects.
    #[test]
    fn lost_origin_with_deleted_or_headless_child_fork_ref_heals() {
        block_on(async {
            // (a) Deleted child with unmarked fork ref over lost parent origin, in both orders.
            for parent_first in [false, true] {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim));
                let parent = test_cell(1);
                let child = test_cell(4);
                let (_, origin) = image(&inner, parent, &[VERSION]).await;
                testing::fork_version(&*inner, child, VERSION, origin, 17).await.unwrap();
                lifecycle::delete(&*inner, child, 20, 1).await.unwrap();
                lifecycle::delete(&*inner, parent, 21, 2).await.unwrap();
                // Lose parent's origin state at `origin.at` while leaving a leftover segment.
                for key in inner.0.keys() {
                    if matches!(
                        layout::kind(&key),
                        layout::Kind::Checkpoint { cell, .. }
                            | layout::Kind::State { cell, .. }
                            | layout::Kind::Segment { cell, .. }
                            if cell == parent
                    ) {
                        inner.delete(&key).await.unwrap();
                    }
                }
                let stray_seg = layout::flat::segment(parent, 0, 99);
                inner
                    .put(&stray_seg, bytes::Bytes::from_static(&[1]), PutMode::Create)
                    .await
                    .unwrap();
                let ref_key = layout::reference(parent, origin.at, child);
                assert!(inner.0.keys().contains(&ref_key));

                if parent_first {
                    // Sweep 1: parent runs first -> it leaves its cell whole, reporting no loss
                    // (the unmarked fork ref still present, its deleted child holding nothing,
                    // board 19163); child still runs in the same sweep and retires the ref.
                    let p1 =
                        bucket_cell::collector::collect_cell(&*inner, parent, 81).await.unwrap();
                    assert_eq!(
                        (p1.skipped, p1.deleted, p1.retired),
                        (1, 0, 0),
                        "parent pass 1 before child retired ref: {p1:?}"
                    );
                    assert!(inner.0.keys().contains(&ref_key), "parent pass 1 kept {ref_key}");
                    assert!(inner.0.keys().contains(&stray_seg), "parent pass 1 kept {stray_seg}");
                    bucket_cell::collector::collect_cell(&*inner, child, 82).await.unwrap();
                    assert!(!inner.0.keys().contains(&ref_key), "child pass must retire {ref_key}");
                    // Sweep 2: parent heals and cleans the bucket.
                    bucket_cell::collector::collect_cell(&*inner, parent, 83).await.unwrap();
                } else {
                    // Sweep 1: child first retires ref, then parent succeeds immediately.
                    bucket_cell::collector::collect_cell(&*inner, child, 81).await.unwrap();
                    bucket_cell::collector::collect_cell(&*inner, parent, 82).await.unwrap();
                }
                assert!(
                    !inner.0.keys().contains(&stray_seg),
                    "parent leftover {stray_seg} was not collected (parent_first={parent_first})"
                );
                assert!(
                    bucket_cell::head::get(&*inner, parent).await.unwrap().is_none(),
                    "deleted parent head remained (parent_first={parent_first})"
                );
                assert!(
                    bucket_cell::head::get(&*inner, child).await.unwrap().is_none(),
                    "deleted child head remained (parent_first={parent_first})"
                );
                let left = testing::uncollected(&*inner).await;
                assert!(
                    left.is_empty(),
                    "bucket not clean after healing (parent_first={parent_first}): {left:?}"
                );
            }

            // (b) Orphan unmarked fork ref whose child has NO head at all over lost parent origin:
            // pass 1 must retire the orphan ref (zero data deleted) so pass 2 cleans the bucket.
            {
                let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
                let inner = Arc::new(Direct(sim));
                let parent = test_cell(1);
                let ghost_child = test_cell(9);
                let (_, origin) = image(&inner, parent, &[VERSION]).await;
                lifecycle::delete(&*inner, parent, 21, 2).await.unwrap();
                for key in inner.0.keys() {
                    if matches!(
                        layout::kind(&key),
                        layout::Kind::Checkpoint { cell, .. }
                            | layout::Kind::State { cell, .. }
                            | layout::Kind::Segment { cell, .. }
                            if cell == parent
                    ) {
                        inner.delete(&key).await.unwrap();
                    }
                }
                let stray_seg = layout::flat::segment(parent, 0, 99);
                inner
                    .put(&stray_seg, bytes::Bytes::from_static(&[1]), PutMode::Create)
                    .await
                    .unwrap();
                let orphan_ref = layout::reference(parent, origin.at, ghost_child);
                let format = layout::format_for_storage(inner.ratchet().storage()).unwrap();
                let bytes = layout::encode(&layout::Reference::of_format(1, format));
                inner.put(&orphan_ref, bytes::Bytes::from(bytes), PutMode::Create).await.unwrap();

                let p1 = bucket_cell::collector::collect_cell(&*inner, parent, 81).await.expect(
                    "pass 1 should retire headless orphan fork ref instead of looping in Lost",
                );
                assert_eq!(p1.retired, 1);
                assert_eq!(p1.deleted, 0);
                assert!(inner.0.keys().contains(&stray_seg), "pass 1 must not delete data");
                assert!(!inner.0.keys().contains(&orphan_ref), "pass 1 must retire {orphan_ref}");

                bucket_cell::collector::collect_cell(&*inner, parent, 82).await.unwrap();
                assert!(!inner.0.keys().contains(&stray_seg), "pass 2 must reclaim {stray_seg}");
                assert!(bucket_cell::head::get(&*inner, parent).await.unwrap().is_none());
                let left = testing::uncollected(&*inner).await;
                assert!(left.is_empty(), "bucket not clean after orphan ref healing: {left:?}");
            }
        });
    }

    // Point 3: an unrecognized entry directly under `<C>refs/` (e.g. from a newer build) must
    // cause the collector to skip deleting anything from that cell cleanly without falsely
    // reporting `Error::Lost` (data gone) and without caching a stale skip digest.
    #[test]
    fn unrecognized_direct_ref_skips_deletes_without_reporting_lost() {
        block_on(async {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let inner = Arc::new(Direct(sim));
            let cell = test_cell(1);
            let (writer, origin) = image(&inner, cell, &[VERSION]).await;
            writer.drop_versions(&BTreeSet::from([VERSION])).await.unwrap();
            // Add a newer segment + state so the dropped version's checkpoint would be reclaimable.
            let _ = testing::versioned_by(&writer, Vec::new(), VERSION + 1).await;
            writer.state_now().await.unwrap();
            let old_checkpoint = inner
                .0
                .keys()
                .into_iter()
                .find(|key| {
                    matches!(layout::kind(key), layout::Kind::Checkpoint { segment, .. }
                        if segment == origin.at)
                })
                .unwrap();
            let direct_unknown = format!("{}future-keeper", layout::references(cell));
            inner.put(&direct_unknown, bytes::Bytes::new(), PutMode::Create).await.unwrap();

            // collect_cell skips cleanly (not Error::Lost) and deletes nothing.
            let report = bucket_cell::collector::collect_cell(&*inner, cell, 81)
                .await
                .expect("unrecognized direct ref under refs/ must skip cleanly, not Error::Lost");
            assert_eq!(report.skipped, 1);
            assert_eq!(report.deleted, 0);
            assert!(inner.0.keys().contains(&old_checkpoint), "must keep {old_checkpoint}");

            // dry_run_cell also skips cleanly with zero candidates (not Error::Lost).
            let dry = Collector::new()
                .dry_run_cell(&*inner, cell)
                .await
                .expect("dry_run_cell must not report Error::Lost on unrecognized direct ref");
            assert!(dry.doomed.is_empty() && dry.retired.is_empty());

            // explain_cell refuses honestly without reporting Error::Lost.
            let explained = Collector::new().explain_cell(&*inner, cell, None).await;
            assert!(
                matches!(explained, Err(bucket_cell::Error::Read(_))),
                "explain_cell should fail with Error::Read (not Error::Lost), got {explained:?}"
            );

            // Once the unrecognized entry is removed, the next pass reclaims (digest was not
            // cached on the skipped pass).
            inner.delete(&direct_unknown).await.unwrap();
            let next = bucket_cell::collector::collect_cell(&*inner, cell, 82).await.unwrap();
            assert!(next.deleted > 0, "next pass must reclaim after unrecognized ref disappears");
            assert!(!inner.0.keys().contains(&old_checkpoint));
        });
    }

    // Review #1470 finding 6306: a single-bucket collector (like the R2 worker, with no cross-
    // bucket router) running over parent's bucket A must NEVER treat a live child homed in
    // bucket B as a headless orphan when parent's origin is lost — `head::get` on bucket A alone
    // is not authoritative for bucket B's child. Both `dry_run_cell` and `collect_cell` must keep
    // the foreign child's reference and report `Error::Lost`.
    #[test]
    fn single_bucket_gc_preserves_live_foreign_child_fork_ref_on_lost_origin() {
        block_on(async {
            let sim = SimBucket::new().at(1).with_ratchet(Arc::new(formats::Ratchet::current()));
            let routed = Arc::new(Direct(sim.clone()));
            let bucket_a = Arc::new(Direct(sim.at(1).own()));
            // Parent homed in bucket 1, live child homed in bucket 2 (no mirror marked in bucket 2,
            // so the child's only fork reference lives in bucket 1).
            let parent = test_cell((1 << 48) | 1);
            let child = test_cell((2 << 48) | 4);
            let (_, origin) = image(&routed, parent, &[VERSION]).await;
            testing::fork_version(&*routed, child, VERSION, origin, 17).await.unwrap();
            lifecycle::delete(&*routed, parent, 21, 2).await.unwrap();

            // Lose parent's origin checkpoint/state/segments in bucket A while keeping a segment
            // that a subsequent pass would wrongly reclaim if the foreign child's ref were deleted.
            for key in bucket_a.0.keys() {
                if matches!(
                    layout::kind(&key),
                    layout::Kind::Checkpoint { cell, .. }
                        | layout::Kind::State { cell, .. }
                        | layout::Kind::Segment { cell, .. }
                        if cell == parent
                ) {
                    bucket_a.delete(&key).await.unwrap();
                }
            }
            let stray_seg = layout::flat::segment(parent, 0, 99);
            bucket_a
                .put(&stray_seg, bytes::Bytes::from_static(&[1]), PutMode::Create)
                .await
                .unwrap();
            let ref_key = layout::reference(parent, origin.at, child);
            assert!(
                bucket_a.0.keys().contains(&ref_key),
                "foreign child fork ref {ref_key} must live in bucket A"
            );

            // Single-bucket dry_run_cell on A must report Error::Lost, NOT plan retiring ref_key.
            let dry = Collector::new().dry_run_cell(&*bucket_a, parent).await;
            assert!(
                matches!(dry, Err(bucket_cell::Error::Lost(_))),
                "single-bucket dry_run_cell must not retire live foreign child ref, got {dry:?}"
            );

            // Single-bucket collect_cell on A must report Error::Lost and preserve ref_key and data.
            let pass = bucket_cell::collector::collect_cell(&*bucket_a, parent, 81).await;
            assert!(
                matches!(pass, Err(bucket_cell::Error::Lost(_))),
                "single-bucket collect_cell must not retire live foreign child ref, got {pass:?}"
            );
            assert!(
                bucket_a.0.keys().contains(&ref_key),
                "single-bucket GC deleted live foreign child's only reference {ref_key}"
            );
            assert!(
                bucket_a.0.keys().contains(&stray_seg),
                "single-bucket GC deleted parent data {stray_seg} under live foreign child"
            );
        });
    }
}
