// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;
use crate::{Description, MemDir};
use bucket_cell::fetch::Limits;
#[allow(unused_imports)]
use bucket_cell::layout::Keys as _;
use extent_device::ExtentId;

const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);

/// TASK-364: an opening takes its cell, making it for a new cell, whose cell it is from then on
/// (doc-20); its cell's head is taken with the cell's epoch. A later placement's taking of the
/// cell, and of the cell's head with the epoch it took it at, fences the cell's writer: its
/// next commit's upload fails, and a placement of a lower token takes the cell back no more.
#[tokio::test(flavor = "multi_thread")]
async fn open_cells_take_their_cells_and_are_fenced_with_them() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::RemovedFxfs;
    LocalCell::make(&dir, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options { token: 5, ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    assert_eq!((head.epoch, head.holder, head.token), (1, 1, 5));
    assert_eq!(head.kind, Some(bucket_cell::cell::Kind::RemovedFxfs));

    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    // Another placement takes the cell, fencing it (TASK-371).
    let taken = bucket_cell::testing::take(&*bucket, CELL, 0x66, 6).await;
    assert_eq!(taken.map(|held| held.head.epoch), Ok(2));
    cell.write(ExtentId::new(CELL.id, 2), 0, &[2; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let fenced = uploader.uploaded(cell.last_commit().unwrap()).await;
    assert!(matches!(fenced, Err(Failure::Bucket(bucket_cell::Error::Fenced))), "{fenced:?}");
    let back = bucket_cell::testing::take(&*bucket, CELL, 0x55, 5).await;
    assert_eq!(back.map(|held| held.head), Err(bucket_cell::Error::Stale));
}

const BLOCK: usize = 4096;

/// board 5359: the cell's disk failing the record of an acknowledgement otherwise than a full
/// disk does (EIO) fails the uploader with it, which stops, and a wait on a later upload returns
/// that failure: before, the record was tried again for ever, as a full disk's is, and the wait
/// never ended. board 16616 (the user's decision, 2026-12-06): the wait on the commit the bucket
/// acknowledged is told `Ok` at that acknowledgement, which the record failing after takes
/// nothing from.
#[tokio::test(flavor = "multi_thread")]
async fn acknowledgements_a_failing_disk_refuses_fail_the_uploader() {
    let scenario = fail::FailScenario::setup();
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///failing"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options { interval: Duration::from_millis(20), ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    let mut running = uploaders();
    assert_eq!(*running.borrow(), 1);
    fail::cfg("wal::start", "return(eio)").unwrap();
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let acknowledged = cell.last_commit().unwrap();
    uploader.uploaded(acknowledged).await.unwrap();
    // The uploader stops by itself, failed: nothing closed it.
    running.wait_for(|running| *running == 0).await.unwrap();
    cell.write(ExtentId::new(CELL.id, 2), 0, &[2; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let waited = uploader.uploaded(cell.last_commit().unwrap()).await;
    let failure = format!("{:#}", waited.unwrap_err());
    assert!(failure.contains("writing the WAL's start"), "{failure}");
    assert_eq!(uploader.failed().map(|failed| format!("{failed:#}")), Some(failure));
    assert!(uploader.last_uploaded() < acknowledged, "recorded on a failing disk");
    fail::remove("wal::start");
    scenario.teardown();
}

/// board 8507: an uploader whose task panics fails what waits for it, naming the panic, and
/// stops, as one failing does: a commit waiting for its upload fails, its close returns, and
/// it counts among the process's running uploaders no more. Before, nothing set its failure,
/// nor said it stopped: the commit waited for ever, as did its close, and a drain counted it
/// running until its bound.
#[tokio::test(flavor = "multi_thread")]
async fn uploaders_that_panic_fail_their_waiters_and_stop() {
    let scenario = fail::FailScenario::setup();
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///panicking"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options { interval: Duration::from_millis(20), ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    assert_eq!(*uploaders().borrow(), 1);
    fail::cfg("upload::turn", "panic").unwrap();
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let waited = uploader.uploaded(cell.last_commit().unwrap()).await;
    fail::remove("upload::turn");
    let failure = format!("{:#}", waited.unwrap_err());
    assert_eq!(failure, "its uploader panicked: failpoint upload::turn panic");
    uploader.close().await;
    assert_eq!(*uploaders().borrow(), 0);
    scenario.teardown();
}

/// board 9412: a panic on another thread holding an uploader's progress, as a bug's under it,
/// fails the uploader, naming it, for every user of the progress after: a commit waiting for its
/// upload fails, its failure and its uploads are read, and it closes, or drops, and stops. Before,
/// each of them found the lock poisoned and panicked in turn: a waiter instead of failing, and a
/// drop unwinding already aborted the process.
#[tokio::test(flavor = "multi_thread")]
async fn uploaders_whose_progress_a_panic_poisoned_fail_and_stop() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let poisoned = "a panic left its progress as it held it";
    for dropped in [false, true] {
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        let dir = MemDir::new();
        let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
        LocalCell::make(&dir, description, Some("memory:///poisoned"), None).unwrap();
        lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let recovering = LocalCell::recover_unmade(dir).unwrap();
        let options = (1, Options { interval: Duration::from_secs(3600), ..Options::default() });
        let (cell, uploader) =
            open(recovering, crate::Options::default(), bucket, options, &host).await.unwrap();
        cell.made().unwrap();
        let shared = uploader.shared.clone();
        let panicked = std::thread::spawn(move || {
            let _progress = shared.progress.lock();
            panic!("a bug holding the uploader's progress");
        });
        assert!(panicked.join().is_err());
        cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
        cell.commit(None).await.unwrap();
        let waited = uploader.uploaded(cell.last_commit().unwrap()).await;
        assert_eq!(format!("{:#}", waited.unwrap_err()), poisoned);
        assert_eq!(
            uploader.failed().map(|failed| format!("{failed:#}")).as_deref(),
            Some(poisoned)
        );
        assert_eq!(uploader.last_uploaded(), 0);
        match dropped {
            false => uploader.close().await,
            true => tokio::task::spawn_blocking(move || drop(uploader)).await.unwrap(),
        }
    }
}

/// Reproducer: `local_cell`'s `bucket_layout_format` (`cell.rs:1653`, `wal.rs:686`) reads
/// `h.bucket().ratchet().storage()` (the host's home bucket ratchet) instead of the cell's own
/// member bucket gate (`bucket.storage_for(cell)`). When the home bucket is at storage 2 (v36)
/// while a member bucket is gated at storage 1 (v35), `LocalCell` + `Uploader` frame and upload
/// v36 segment footers and v36 own-extent footers directly into the storage-1 member bucket,
/// violating doc-28's storage ratchet contract.
#[tokio::test(flavor = "multi_thread")]
async fn routed_member_cell_upload_must_respect_member_storage_gate() {
    use bucket_cell::bucket::Bucket as _;
    use bucket_cell::layout::{self, FORMAT_STORAGE_V1};
    use bucket_cell::object_bucket::{Resolve, RoutedBucket};
    use std::collections::BTreeMap;

    struct Members(BTreeMap<u16, Arc<ObjectBucket>>);
    impl Resolve<ObjectBucket> for Members {
        fn open<'a>(
            &'a self,
            _home: &'a ObjectBucket,
            number: u16,
        ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, bucket_cell::Error>> {
            let found = self.0.get(&number).cloned().ok_or(bucket_cell::Error::NoBucket(number));
            Box::pin(async move { found })
        }
    }

    const MEMBER_CELL: CellId = CellId { tenant: 7, id: (2u64 << 48) | 5 };

    // Home bucket (bucket 1) is on storage 2 (current); member bucket (bucket 2) is gated at
    // storage 1 (v35).
    let home = Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""));
    bucket_cell::identity::format(&*home, &Default::default()).await.unwrap();
    let member = Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""));
    let v1_gates =
        formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    member
        .put(layout::FORMATS, v1_gates.encode().into(), bucket_cell::bucket::PutMode::Create)
        .await
        .unwrap();
    bucket_cell::gates::load_for_host(&*member, member.ratchet()).await.unwrap();
    lifecycle::create(&*member, MEMBER_CELL, 0).await.unwrap();

    let routed = Arc::new(RoutedBucket::new(
        home.clone(),
        Arc::new(Members(BTreeMap::from([(2, member.clone())]))),
    ));
    assert_eq!(
        routed.ratchet().storage(),
        formats::gates::CURRENT_STORAGE,
        "home bucket must be on current storage version"
    );
    assert_eq!(
        routed.storage_for(MEMBER_CELL).await.unwrap(),
        1,
        "member bucket 2 must be gated at storage 1"
    );

    let tmp = tempfile::tempdir().unwrap();
    let local_host = crate::Host::new();
    assert_eq!(local_host.bucket().ratchet().storage(), formats::gates::CURRENT_STORAGE);
    let description =
        Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: MEMBER_CELL };
    let dir = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::make(&dir, description, Some("memory:///member-ratchet"), None).unwrap();
        dir
    });

    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let recovering = blocking(|| LocalCell::recover_unmade(dir).unwrap());
    let cell_opts = crate::Options { large_extent: 2 * BLOCK as u64, ..crate::Options::default() };
    let upload_opts = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        ack_coalesce: Duration::ZERO,
        relocate: false,
        ..Options::default()
    };
    let (cell, uploader) =
        open(recovering, cell_opts, routed.clone(), (1, upload_opts), &host).await.unwrap();
    blocking(|| cell.made().unwrap());

    // Write both a small extent (stored in a segment object) and a large extent (stored in an
    // own-extent object), commit, and upload both to the storage-1 member bucket.
    let small = ExtentId::new(MEMBER_CELL.id, 1);
    let large = ExtentId::new(MEMBER_CELL.id, 2);
    cell.write(small, 0, &[0x11u8; BLOCK]).await.unwrap();
    cell.write(large, 0, &[0x22u8; 3 * BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    let epoch = cell.last_commit().unwrap();
    uploader.uploaded(epoch).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();

    // Every segment footer and own-extent footer uploaded into the storage-1 member bucket must be
    // encoded at v35 (`FORMAT_STORAGE_V1`), not v36.
    let all = member.list(&MEMBER_CELL.prefix()).await.unwrap();
    let mut checked_segments = 0usize;
    let mut checked_own = 0usize;
    for meta in &all {
        match layout::kind(&meta.key) {
            layout::Kind::Segment { .. } => {
                let obj = member.get(&meta.key).await.unwrap();
                let frame = extent_frame::Frame::of(&obj.bytes).unwrap();
                let range = frame.footer();
                let footer = &obj.bytes[range.start as usize..range.end as usize];
                let version: u32 = layout::decode(&footer[..4]).unwrap();
                assert_eq!(
                    version, FORMAT_STORAGE_V1,
                    "segment {} uploaded into storage-1 member bucket has footer v{version} \
                     instead of v{FORMAT_STORAGE_V1}",
                    meta.key
                );
                checked_segments += 1;
            }
            layout::Kind::Extent { .. } => {
                let obj = member.get(&meta.key).await.unwrap();
                let frame = extent_frame::Frame::of(&obj.bytes).unwrap();
                let range = frame.footer();
                let footer = &obj.bytes[range.start as usize..range.end as usize];
                let version: u32 = layout::decode(&footer[..4]).unwrap();
                assert_eq!(
                    version, FORMAT_STORAGE_V1,
                    "own-extent {} uploaded into storage-1 member bucket has footer v{version} \
                     instead of v{FORMAT_STORAGE_V1}",
                    meta.key
                );
                checked_own += 1;
            }
            _ => {}
        }
    }
    assert!(checked_segments > 0, "expected at least one uploaded segment in member bucket");
    assert!(checked_own > 0, "expected at least one uploaded own-extent in member bucket");
}

/// Board 16540 (review 826 #4876, #4884, #4885): `Uploader::fork_version` reuses the writer's
/// in-memory `State` captured when the version's cutting segment was acknowledged
/// (`CheckpointHint::State`), reading neither checkpoints nor segment footers from the bucket even
/// when an earlier checkpoint exists and later commits advanced `writer.state()` past the version.
/// Also verifies that explicit `drop_versions` and rolling `keep_last` retention prune cached
/// writer snapshots so long-lived cells never leak historical states.
#[tokio::test(flavor = "multi_thread")]
async fn live_fork_version_reuses_writer_state_without_reading_checkpoints_or_segments() {
    #[derive(Debug)]
    struct RecordingStore {
        inner: object_store::memory::InMemory,
        ops: std::sync::Mutex<Vec<(&'static str, String)>>,
    }

    impl std::fmt::Display for RecordingStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "RecordingStore")
        }
    }

    impl object_store::ObjectStore for RecordingStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.ops.lock().unwrap().push(("PUT", location.to_string()));
            self.inner.put_opts(location, payload, opts)
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.ops.lock().unwrap().push(("PUT_MP", location.to_string()));
            self.inner.put_multipart_opts(location, opts)
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let kind = if options.head {
                "HEAD"
            } else if options.range.is_some() {
                "GET_RANGE"
            } else {
                "GET"
            };
            self.ops.lock().unwrap().push((kind, location.to_string()));
            self.inner.get_opts(location, options)
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.ops
                .lock()
                .unwrap()
                .push(("LIST", prefix.map_or_else(String::new, ToString::to_string)));
            self.inner.list(prefix)
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.ops
                .lock()
                .unwrap()
                .push(("LIST_DELIM", prefix.map_or_else(String::new, ToString::to_string)));
            self.inner.list_with_delimiter(prefix)
        }

        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let store = Arc::new(RecordingStore {
        inner: object_store::memory::InMemory::new(),
        ops: std::sync::Mutex::new(Vec::new()),
    });
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///board-16540"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
    let options = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        relocate: false,
        ..Options::default()
    };
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();

    // 1. Write segment 0 and checkpoint it so an earlier checkpoint exists in the bucket.
    cell.write(ExtentId { cell: CELL.id, sequence: 1 }, 0, &[1u8; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    uploader.shared.writer().unwrap().checkpoint().await.unwrap();

    // 2. Write additional extents, commit them, and cut version 1.
    for seq in 2..4 {
        cell.write(ExtentId { cell: CELL.id, sequence: seq }, 0, &[seq as u8; BLOCK])
            .await
            .unwrap();
    }
    cell.commit(None).await.unwrap();
    let version = extent_frame::segment::NewVersion { id: 1, keep_last: None };
    let c1 = cell.commit_version(version, false).await.unwrap();
    uploader.uploaded(c1).await.unwrap();

    let writer = uploader.shared.writer().unwrap();
    let parent_head = writer.head().await;
    let v1_at =
        parent_head.versions.iter().find(|v| v.id == 1).expect("version 1 named in head").at;
    let v1_epoch = parent_head.epoch_of(v1_at).expect("epoch of v1_at");
    let expected_ckpt = parent_head.paths.checkpoint(CELL, v1_at, v1_epoch);
    let parent_head_key = bucket_cell::layout::head(CELL);
    assert!(
        v1_at > 0,
        "version 1 should be cut past segment 0 so segment-0 check cannot mask bugs"
    );

    // 3. Advance the writer with another committed & uploaded segment AFTER version 1 so
    //    `writer.state().through` is strictly past `v1_at`.
    for seq in 4..6 {
        cell.write(ExtentId { cell: CELL.id, sequence: seq }, 0, &[seq as u8; BLOCK])
            .await
            .unwrap();
    }
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();

    assert!(
        writer.version_state(1, v1_at).is_some(),
        "writer must retain version 1's snapshot at its real cutting segment v1_at={v1_at} after advancing"
    );

    // 4. Clear recorded operations, run live `fork_version`, and verify every bucket request:
    //    - 0 `GET_RANGE` (no segment footer reads)
    //    - 0 `LIST`/`LIST_DELIM` on any `ckpt` prefix (no checkpoint discovery listings)
    //    - 0 `GET` on any `ckpt` or `seg` key (no checkpoint or segment recovery reads)
    //    - Exactly 1 doc-18/doc-33 version-fencing parent scan (`states::trusted_waiting`: on
    //      layout 39, `head::read` brackets the epoch-state read with 2 parent head GETs + 1
    //      `e` delimiter list + 1 `e/*/state` list + 1 `e/*/state/*` GET; on layout 38, 1 parent
    //      head GET and 0 epoch-state reads)
    //    - Exactly 1 exact-key `HEAD` on `expected_ckpt` (for `CELL` at `v1_at`), followed by
    //      `PUT` of `expected_ckpt` built directly from `CheckpointHint::State` (review 834 #4919).
    store.ops.lock().unwrap().clear();
    let child_id = CellId { tenant: CELL.tenant, id: CELL.id + 1 };
    let child = bucket_cell::layout::Child { cell: child_id, owner: 0 };
    let inheriting = uploader.inheriting(child).await.unwrap();
    uploader.fork_version(1, child, inheriting).await.unwrap();
    let recorded = std::mem::take(&mut *store.ops.lock().unwrap());

    assert!(
        !recorded.iter().any(|(op, _)| *op == "GET_RANGE"),
        "board 16540: live fork_version must not read segment footers via GET_RANGE: {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|(op, key)| (*op == "LIST" || *op == "LIST_DELIM") && key.contains("ckpt")),
        "board 16540: live fork_version must not list ckpt prefixes: {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|(op, key)| *op == "GET" && (key.contains("ckpt") || key.contains("seg"))),
        "board 16540: live fork_version must not GET checkpoints or segments: {recorded:?}"
    );
    let state_lists = recorded
        .iter()
        .filter(|(op, key)| (*op == "LIST" || *op == "LIST_DELIM") && key.contains("/state"))
        .count();
    let state_gets =
        recorded.iter().filter(|(op, key)| *op == "GET" && key.contains("/state/")).count();
    assert!(
        state_lists <= 1 && state_gets <= 1,
        "board 16540: live fork_version must perform at most 1 epoch-state list+get for version fencing (got lists={state_lists}, gets={state_gets}): {recorded:?}"
    );
    let expected_head_gets = if state_lists > 0 { 2 } else { 1 };
    let parent_head_gets =
        recorded.iter().filter(|(op, key)| *op == "GET" && key == &parent_head_key).count();
    assert_eq!(
        parent_head_gets, expected_head_gets,
        "board 16540: live fork_version must perform exactly one trusted parent head read ({expected_head_gets} head GETs): {recorded:?}"
    );
    let ckpt_heads: Vec<&str> = recorded
        .iter()
        .filter(|(op, key)| *op == "HEAD" && key.contains("ckpt"))
        .map(|(_, key)| key.as_str())
        .collect();
    assert_eq!(
        ckpt_heads,
        vec![expected_ckpt.as_str()],
        "board 16540: checkpoint_at_with must exact-key HEAD only the target checkpoint {expected_ckpt}: {recorded:?}"
    );
    assert!(
        recorded.iter().any(|(op, key)| *op == "PUT" && key == &expected_ckpt),
        "board 16540: checkpoint_at_with must PUT the target checkpoint {expected_ckpt}: {recorded:?}"
    );

    // Recover the child cell from its fork origin and confirm it sees exactly version 1's extents
    // (1..4), not 4..6.
    let child_head = bucket_cell::head::get(&*bucket, child_id).await.unwrap().unwrap();
    let recovered =
        bucket_cell::recovery::recover_under(&*bucket, child_id, child_head.origin(), &cell.keys())
            .await
            .unwrap();
    assert!(recovered.state.extents.contains_key(&ExtentId { cell: CELL.id, sequence: 1 }));
    assert!(recovered.state.extents.contains_key(&ExtentId { cell: CELL.id, sequence: 3 }));
    assert!(!recovered.state.extents.contains_key(&ExtentId { cell: CELL.id, sequence: 4 }));

    // 5. Dropping version 1 must prune its cached snapshot at its real `v1_at` (review 826 #4884).
    uploader.drop_versions(&BTreeSet::from([1])).await.unwrap();
    assert!(
        writer.version_state(1, v1_at).is_none(),
        "dropped version 1 snapshot at v1_at={v1_at} must be removed from Writer"
    );

    // 6. Rolling retention (`keep_last = Some(1)`) must prune evicted snapshots without explicit
    //    `drop_versions` calls so long-lived writers never leak snapshots (review 826 #4876).
    let mut prev_id_and_at: Option<(u64, u64)> = None;
    for id in 2u64..=12 {
        cell.write(ExtentId { cell: CELL.id, sequence: 100 + id }, 0, &[id as u8; BLOCK])
            .await
            .unwrap();
        cell.commit(None).await.unwrap();
        let c = cell
            .commit_version(extent_frame::segment::NewVersion { id, keep_last: Some(1) }, false)
            .await
            .unwrap();
        uploader.uploaded(c).await.unwrap();
        let at = writer
            .head()
            .await
            .versions
            .iter()
            .find(|v| v.id == id)
            .expect("latest rolling version named")
            .at;
        assert!(writer.version_state(id, at).is_some(), "latest rolling version {id} cached");
        if let Some((old_id, old_at)) = prev_id_and_at {
            assert!(
                writer.version_state(old_id, old_at).is_none(),
                "rolling keep_last=1 must prune evicted version {old_id} snapshot"
            );
        }
        assert!(
            writer.version_state_count() <= 1,
            "keep_last=1 must retain at most 1 version snapshot, got {}",
            writer.version_state_count()
        );
        prev_id_and_at = Some((id, at));
    }

    uploader.close().await;
    cell.close().await.unwrap();
}

/// board 16717: end-to-end POSIX WAL (`Fsync::Wal`) lifecycle — commit synced to WAL +
/// `<C>head.wal = Some(W_A)` before ack, hard crash before cold upload, foreign host refused
/// with `Error::WalHeld { wal: W_A }`, read-only inspect still succeeds reporting `W_A`, same-WAL
/// reattach on a fresh host replays data + uploads to cold + detaches `<C>head.wal = None`, after
/// which the foreign host takes over and reads the recovered commits.
#[tokio::test(flavor = "multi_thread")]
async fn posix_wal_commit_crash_foreign_refusal_reattach_and_detach() {
    use crate::posix_wal::{PosixWal, WalOptions};
    use bucket_cell::layout::Fsync;

    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let wal_dir_a = tempfile::tempdir().unwrap();
    let wal_dir_b = tempfile::tempdir().unwrap();
    let wal_opts =
        WalOptions { segment_bytes: 256 * 1024, preallocate_segments: 1, max_bytes: None };
    let wal_a = PosixWal::open(wal_dir_a.path(), wal_opts).await.unwrap();
    let wal_id_a = wal_a.id();
    let wal_b = PosixWal::open(wal_dir_b.path(), wal_opts).await.unwrap();
    assert_ne!(wal_id_a, wal_b.id());

    let dir_a = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::Disk;
    LocalCell::make(&dir_a, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();

    // Open with `interval = Duration::MAX` and `upload_closed = false` so cold uploads do not
    // run before our simulated host crash.
    let opts_a = Options {
        token: 5,
        interval: Duration::MAX,
        upload_closed: false,
        wal: Some(wal_a.clone()),
        fsync: Fsync::Wal,
        ..Options::default()
    };
    let (cell_a, uploader_a) = open(
        LocalCell::recover_unmade(dir_a.clone()).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, opts_a),
        &runtime,
    )
    .await
    .unwrap();
    cell_a.made().unwrap();
    assert!(uploader_a.waits_for_wal());

    let ext1 = ExtentId::new(CELL.id, 1);
    let payload1 = vec![0x5Au8; 8192];
    cell_a.write(ext1, 0, &payload1).await.unwrap();
    cell_a.commit_ordered(Some(b"wal-commit-1")).await.unwrap();
    let epoch1 = cell_a.last_commit().unwrap();
    uploader_a.make_wal_durable(epoch1).await.unwrap();

    // `<C>head.wal` must name `wal_id_a` and `<C>head.level` must be `Some(Fsync::Wal)` before ack,
    // while cold object storage still holds no uploaded commits.
    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    assert_eq!(head.wal, Some(wal_id_a));
    assert_eq!(head.level, Some(Fsync::Wal));
    assert_eq!(uploader_a.wal_id(), Some(wal_id_a));
    assert_eq!(uploader_a.status().unwrap().fsync, Fsync::Wal);
    assert_eq!(uploader_a.status().unwrap().wal, Some(wal_id_a));
    assert_eq!(uploader_a.last_uploaded(), 0);

    // Simulate a hard host crash: cut short without clean close and drop `wal_a` (releasing flock
    // as when a dead pod/node loses its lock and PVC detaches).
    (uploader_a.cut_short())();
    uploader_a.close().await;
    drop(cell_a);
    drop(wal_a);

    // Foreign host B (different WAL UUID `wal_b`) MUST be refused with `Error::WalHeld`.
    let dir_b = MemDir::new();
    LocalCell::make(&dir_b, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_b =
        Options { token: 6, wal: Some(wal_b.clone()), fsync: Fsync::Ordered, ..Options::default() };
    let refused = open(
        LocalCell::recover_unmade(dir_b.clone()).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (2, opts_b.clone()),
        &runtime,
    )
    .await;
    match refused {
        Err(Failure::Bucket(bucket_cell::Error::WalHeld { cell, wal })) => {
            assert_eq!(cell, CELL);
            assert_eq!(wal, wal_id_a);
        }
        Ok(_) => panic!("foreign host B must not take over WAL-held cell"),
        Err(other) => panic!("expected WalHeld, got {other:?}"),
    }

    // Read-only inspection from foreign host B (on a previously-made local cell directory) MUST
    // still succeed even when `opts_b.wal != head.wal`, reporting `wal == Some(wal_id_a)` and
    // `fsync == Fsync::Wal` so operators can identify the owning StatefulSet PVC.
    let dir_a_ro = dir_a.clone();
    let claimed_ro = LocalCell::claim_read_only(dir_a_ro).unwrap();
    let inspected = inspect_cancellable(claimed_ro, bucket.clone(), opts_b.clone(), &runtime, None)
        .await
        .unwrap();
    let dur = inspected.durability.expect("bucket-backed cell has durability metadata");
    assert_eq!(dur.fsync, Fsync::Wal);
    assert_eq!(dur.wal, Some(wal_id_a));

    // Reattach the SAME WAL volume (`wal_dir_a`) on a fresh host C with empty local JBOD.
    let wal_a_reattached = PosixWal::open(wal_dir_a.path(), wal_opts).await.unwrap();
    assert_eq!(wal_a_reattached.id(), wal_id_a);
    assert_eq!(wal_a_reattached.recovered_cells(), vec![CELL]);

    let dir_c = MemDir::new();
    LocalCell::make(&dir_c, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_c = Options {
        token: 6,
        interval: Duration::from_millis(50),
        wal: Some(wal_a_reattached.clone()),
        // Omit `fsync: Fsync::Wal`: persisted `head.level == Some(Fsync::Wal)` must re-activate it!
        fsync: Fsync::Ordered,
        ..Options::default()
    };
    let (cell_c, uploader_c) = open(
        LocalCell::recover_unmade(dir_c).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (3, opts_c),
        &runtime,
    )
    .await
    .unwrap();
    cell_c.made().unwrap();
    assert!(uploader_c.waits_for_wal(), "head.level == Some(Fsync::Wal) must persist across opens");
    assert_eq!(cell_c.root().unwrap(), b"wal-commit-1");
    let mut got = vec![0u8; payload1.len()];
    cell_c.read(ext1, 0, &mut got).unwrap();
    assert_eq!(got, payload1);

    // Wait for cold upload to catch up, then verify `<C>head.wal` detaches to `None`.
    uploader_c.uploaded(cell_c.last_commit().unwrap()).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
        if head.wal.is_none() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "head.wal did not detach after cold upload ack"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    uploader_c.close().await;
    cell_c.close().await.unwrap();

    // Now foreign host B (holding `wal_b`) takes over cleanly and reads the uploaded state!
    let dir_b2 = MemDir::new();
    LocalCell::make(&dir_b2, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_b2 = Options { token: 7, wal: Some(wal_b.clone()), ..Options::default() };
    let (cell_b2, uploader_b2) = open(
        LocalCell::recover_unmade(dir_b2).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (4, opts_b2),
        &runtime,
    )
    .await
    .unwrap();
    cell_b2.made().unwrap();
    assert_eq!(cell_b2.root().unwrap(), b"wal-commit-1");
    let mut got_b2 = vec![0u8; payload1.len()];
    let got_b2 = match cell_b2.read(ext1, 0, &mut got_b2) {
        Ok(()) => got_b2,
        Err(err) => {
            let loc = err
                .downcast_ref::<crate::BucketData>()
                .unwrap_or_else(|| panic!("unexpected read error: {err:#}"))
                .location
                .clone();
            let fetcher = bucket_cell::fetch::Fetcher::new(
                bucket.clone(),
                Budget::new(Limits::UNBOUNDED),
                memory.clone(),
                None,
            );
            fetcher
                .read(ext1, &loc, 0, loc.len, bucket_cell::fetch::Priority::Demand)
                .await
                .unwrap()
        }
    };
    assert_eq!(got_b2, payload1);
    uploader_b2.close().await;
    cell_b2.close().await.unwrap();
}

/// board 16717: `force_drop_wal` explicitly clears a foreign POSIX WAL marker and takes over from
/// cold bucket state, discarding un-uploaded WAL commits.
#[tokio::test(flavor = "multi_thread")]
async fn posix_wal_force_drop_wal_clears_marker_and_takes_over() {
    use crate::posix_wal::{PosixWal, WalOptions};
    use bucket_cell::layout::Fsync;

    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let wal_dir_a = tempfile::tempdir().unwrap();
    let wal_dir_b = tempfile::tempdir().unwrap();
    let wal_opts =
        WalOptions { segment_bytes: 256 * 1024, preallocate_segments: 1, max_bytes: None };
    let wal_a = PosixWal::open(wal_dir_a.path(), wal_opts).await.unwrap();
    let wal_b = PosixWal::open(wal_dir_b.path(), wal_opts).await.unwrap();

    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::Disk;
    let dir_a = MemDir::new();
    LocalCell::make(&dir_a, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();

    let opts_a = Options {
        token: 5,
        interval: Duration::MAX,
        upload_closed: false,
        wal: Some(wal_a.clone()),
        fsync: Fsync::Wal,
        ..Options::default()
    };
    let (cell_a, uploader_a) = open(
        LocalCell::recover_unmade(dir_a.clone()).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, opts_a),
        &runtime,
    )
    .await
    .unwrap();
    cell_a.made().unwrap();
    cell_a.commit_ordered(Some(b"wal-only-lost")).await.unwrap();
    uploader_a.make_wal_durable(cell_a.last_commit().unwrap()).await.unwrap();
    assert_eq!(
        bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().wal,
        Some(wal_a.id())
    );
    (uploader_a.cut_short())();
    uploader_a.close().await;
    drop(cell_a);

    // Foreign host B takes over with `force_drop_wal: true`: succeeds and clears `head.wal`.
    let dir_b = MemDir::new();
    LocalCell::make(&dir_b, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_b =
        Options { token: 6, wal: Some(wal_b.clone()), force_drop_wal: true, ..Options::default() };
    let (cell_b, uploader_b) = open(
        LocalCell::recover_unmade(dir_b).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (2, opts_b),
        &runtime,
    )
    .await
    .unwrap();
    cell_b.made().unwrap();
    assert_eq!(bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().wal, None);
    assert!(
        cell_b.root().unwrap().is_empty(),
        "un-uploaded WAL commit must be discarded on force drop"
    );
    uploader_b.close().await;
    cell_b.close().await.unwrap();
}

/// board 16717: `Fsync::Wal` is gated until `storage >= 7` (`STORAGE_WAL`), detaches
/// `Record::wal = None` while open when cold uploads catch up, and re-attaches on the next WAL
/// commit.
#[tokio::test(flavor = "multi_thread")]
async fn posix_wal_gated_until_storage_v7_and_detaches_while_open() {
    use crate::posix_wal::{PosixWal, WalOptions};
    use bucket_cell::layout::{Fsync, STORAGE_WAL};

    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let wal_dir = tempfile::tempdir().unwrap();
    let wal = PosixWal::open(
        wal_dir.path(),
        WalOptions { segment_bytes: 256 * 1024, preallocate_segments: 1, max_bytes: None },
    )
    .await
    .unwrap();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::Disk;

    // Storage gate pinned to 6 refuses `Fsync::Wal` with `FormatGated`.
    let bucket_v6 = Arc::new(
        ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "")
            .with_ratchet(Arc::new(
                formats::Ratchet::from_gates(formats::Gates {
                    storage: 6,
                    ..formats::Gates::current()
                })
                .unwrap(),
            ))
            .unrouted(),
    );
    let dir_v6 = MemDir::new();
    LocalCell::make(&dir_v6, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket_v6, CELL, 1).await.unwrap();
    let gated = open(
        LocalCell::recover_unmade(dir_v6).unwrap(),
        crate::Options::default(),
        bucket_v6,
        (1, Options { token: 1, wal: Some(wal.clone()), fsync: Fsync::Wal, ..Options::default() }),
        &runtime,
    )
    .await;
    let err = gated.err().expect("expected FormatGated at storage 6");
    assert!(
        matches!(
            err,
            Failure::Bucket(bucket_cell::Error::FormatGated { needed: STORAGE_WAL, gated: 6, .. })
        ),
        "expected FormatGated at storage 6, got {err:?}"
    );

    // Storage gate at 7 succeeds, detaches after cold ack while open, and re-attaches on next write.
    let bucket_v7 =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir_v7 = MemDir::new();
    LocalCell::make(&dir_v7, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket_v7, CELL, 1).await.unwrap();
    let (cell, uploader) = open(
        LocalCell::recover_unmade(dir_v7).unwrap(),
        crate::Options::default(),
        bucket_v7.clone(),
        (
            1,
            Options {
                token: 1,
                interval: Duration::MAX,
                upload_closed: false,
                wal: Some(wal.clone()),
                fsync: Fsync::Wal,
                ..Options::default()
            },
        ),
        &runtime,
    )
    .await
    .unwrap();
    cell.made().unwrap();

    cell.commit_ordered(Some(b"c1")).await.unwrap();
    let e1 = cell.last_commit().unwrap();
    uploader.make_wal_durable(e1).await.unwrap();
    assert_eq!(
        bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal,
        Some(wal.id())
    );

    // Explicitly upload commit 1 while cell remains open -> `head.wal` must detach to `None`.
    uploader.uploaded(e1).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal.is_none() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "head.wal did not detach while open");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Second commit re-attaches `head.wal = Some(wal.id())`, then clean close detaches it again.
    cell.commit_ordered(Some(b"c2")).await.unwrap();
    let e2 = cell.last_commit().unwrap();
    uploader.make_wal_durable(e2).await.unwrap();
    assert_eq!(
        bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal,
        Some(wal.id())
    );
    uploader.close().await;
    cell.close().await.unwrap();
    assert_eq!(bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal, None);
}

/// Board 16816: when a local fork's background `fork_claimed_with_token` fails because its parent
/// cell or version is gone (`Error::Deleted`), the uploader must preserve the typed
/// `bucket_cell::Error` in its `Failure` chain so callers classify it as `EROFS` rather than
/// generic `EIO`.
#[tokio::test(flavor = "multi_thread")]
async fn failed_local_fork_preserves_deleted_bucket_error() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let memory = Arc::new(object_store::memory::InMemory::new());
    let bucket = Arc::new(ObjectBucket::new(memory, "").unrouted());

    // Create a parent cell, upload one block, and cut version 1.
    let parent = bucket_cell::layout::test_cell(10);
    let child = bucket_cell::layout::test_cell(11);
    let parent_dir = MemDir::new();
    let parent_desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: parent };
    LocalCell::make(&parent_dir, parent_desc, Some("memory:///fork-err"), None).unwrap();
    lifecycle::create(&*bucket, parent, 1).await.unwrap();
    let base_options = Options {
        token: 1,
        interval: Duration::from_secs(3600),
        relocate: false,
        ..Options::default()
    };
    let (parent_cell, parent_uploader) = open(
        LocalCell::recover_unmade(parent_dir).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, base_options.clone()),
        &host,
    )
    .await
    .unwrap();
    parent_cell.made().unwrap();
    parent_cell.write(ExtentId::new(parent.id, 1), 0, &[0xAB; BLOCK]).await.unwrap();
    let v_commit = parent_cell
        .commit_version(extent_frame::segment::NewVersion { id: 1, keep_last: None }, false)
        .await
        .unwrap();
    parent_uploader.uploaded(v_commit).await.unwrap();
    parent_uploader.recorded(v_commit).await.unwrap();

    // Open the version read-only and prepare a local fork, then drop version 1 before the child's
    // background fork protocol runs.
    let at_dir = MemDir::new();
    let at_desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: parent };
    LocalCell::make_copy(&at_dir, at_desc, Some("memory:///fork-err"), None, Some(1)).unwrap();
    let (at_cell, at_uploader) = open(
        LocalCell::recover_unmade(at_dir).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, base_options.clone()),
        &host,
    )
    .await
    .unwrap();
    let local_fork = at_uploader.local_fork(Child { cell: child, owner: 0x42 }).await.unwrap();

    // Drop version 1 from the parent so `fork_claimed_with_token` fails with `Error::Deleted`.
    parent_uploader.drop_versions(&BTreeSet::from([1])).await.unwrap();

    let child_dir = MemDir::new();
    let child_desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: child };
    LocalCell::make(&child_dir, child_desc, Some("memory:///fork-err"), None).unwrap();
    let (child_cell, child_uploader) = open_first_cancellable(
        LocalCell::recover_unmade(child_dir).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (2, base_options),
        &host,
        First::Fork(Box::new(local_fork)),
        None,
    )
    .await
    .unwrap();

    let err = child_uploader.born().await.expect_err("local fork of dropped version must fail");
    let has_deleted = match &err {
        Failure::Bucket(bucket_cell::Error::Deleted) => true,
        Failure::Local(inner) => inner.chain().any(|cause| {
            matches!(cause.downcast_ref::<bucket_cell::Error>(), Some(bucket_cell::Error::Deleted))
        }),
        _ => false,
    };
    assert!(
        has_deleted,
        "board 16816: expected typed Error::Deleted in failure chain, got: {err:?}"
    );

    child_uploader.close().await;
    child_cell.close().await.unwrap();
    at_uploader.close().await;
    at_cell.close().await.unwrap();
    parent_uploader.close().await;
    parent_cell.close().await.unwrap();
}
