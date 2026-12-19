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
            let report = compare(&bucket, &writer, VERSION).await;
            assert_eq!(report.drop.unwrap().reclaimable_bytes > 0, expired);
            assert_eq!(report.references.iter().any(|r| r.status == "expired"), expired);
            assert_eq!(!sim.keys().contains(&pin.key().to_owned()), expired);
        }
        let bucket = Arc::new(Direct(SimBucket::new()));
        let (writer, origin) = image(&bucket, test_cell(1), &[VERSION]).await;
        lifecycle::refer_ephemeral(&*bucket, origin, 42, test_cell(4)).await.unwrap();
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
mod handoff {
    use super::*;
    use bucket_cell::bucket::{ByteRange, Error, Listing, Meta, Object, Page, PutMode, Version};

    #[derive(Clone, Copy)]
    enum Transfer {
        Migrate,
        Promote,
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
            let child = test_cell(4);
            let old = layout::ephemeral_reference(o.parent, o.at, 42, child);
            if prefix == self.split && first.iter().any(|m| m.key == old) {
                first.retain(|m| m.key != old);
                match self.transfer {
                    Transfer::Migrate => {
                        lifecycle::refer_ephemeral(&*self.inner, o, 41, child).await.unwrap();
                    }
                    Transfer::Promote => {
                        let keys = lifecycle::PromoteKeys {
                            owner: 99,
                            kek: None,
                            deks: Vec::new(),
                            inherited: Vec::new(),
                        };
                        lifecycle::promote_ephemeral(
                            &*self.inner,
                            child,
                            bucket_cell::cell::Kind::Disk,
                            Some(o),
                            42,
                            &keys,
                        )
                        .await
                        .unwrap();
                    }
                }
                lifecycle::unrefer_ephemeral(&*self.inner, o, 42, child).await.unwrap();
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
        lifecycle::refer_ephemeral(&*inner, origin, 42, test_cell(4)).await.unwrap();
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
    #[ignore = "board 18881: collector::active_referenced flat-lists <C>refs/<at>/ and misses a migrating origin across pages"]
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
    #[ignore = "board 18881: collector::active_referenced flat-lists <C>refs/<at>/ and misses a promoting origin across pages"]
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

    // Board 18894: collector::abandon flat-lists <parent>/refs/<at>/ to check whether
    // another live incarnation holds `child` before abandoning a staged promotion head.
    // Even in lexicographical order (with other ephemeral forks between incarnations 41
    // and 42), a live migration 42 -> 41 across pages hides `child`, and abandon marks
    // `child`'s head deleted.
    #[test]
    #[ignore = "board 18894: collector::abandon flat-lists <C>refs/<at>/ and misses a migrating ephemeral child across pages"]
    fn abandon_promotion_preserves_migrating_ephemeral_child() {
        block_on(async {
            let sim = SimBucket::new().with_ratchet(Arc::new(formats::Ratchet::current()));
            let inner = Arc::new(Direct(sim));
            let parent = test_cell(1);
            let child = test_cell(4);
            let (_, origin) = image(&inner, parent, &[VERSION]).await;
            lifecycle::refer_ephemeral(&*inner, origin, 10, child).await.unwrap();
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
            // Migrated to live incarnation 42 before old incarnation 10 was decommissioned.
            lifecycle::refer_ephemeral(&*inner, origin, 42, child).await.unwrap();
            lifecycle::decommission(&*inner, &BTreeSet::from([0]), 10, 100).await.unwrap();
            let pages = Pages {
                inner: Arc::clone(&inner),
                origin,
                split: layout::origin(parent, origin.at),
                transfer: Transfer::Migrate,
            };
            bucket_cell::collector::collect_cell(&pages, child, 81).await.unwrap();
            let head = bucket_cell::head::get(&*inner, child).await.unwrap().unwrap();
            assert!(
                !head.deleted(),
                "live migrated child {child}'s staged promotion head was abandoned"
            );
        });
    }
}
