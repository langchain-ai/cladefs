// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;
use crate::cache;
use crate::dax::{Access, SecondStage};
use crate::pages::{Arena, PhysLocation, page_size};
use futures::executor::block_on;

const BLOCK: usize = OpenCell::BLOCK_SIZE as usize;

/// A new open cell of `capacity` bytes, in a directory of its own, kept in a memory bucket of
/// the directory's, which the open cells made in it share.
async fn cell(capacity: u64) -> (OpenCell, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    (made(&dir.path().join("store"), capacity).await, dir)
}

/// A new cell directory at `path`, of `capacity` bytes, kept in the memory bucket of the
/// directory `path` is in ([`cell`]).
async fn made(path: &Path, capacity: u64) -> OpenCell {
    let named = path.parent().unwrap().file_name().unwrap().to_string_lossy().into_owned();
    Opening::here(crate::ArenaChoice::PublicOnly)
        .unwrap()
        .create_kept(path, capacity, CellOf::New(0), &format!("memory:///{named}"))
        .await
        .unwrap()
}

fn id(cell: &OpenCell, sequence: u64) -> ExtentId {
    ExtentId { cell: cell.cell().id, sequence }
}

/// `len` bytes of `byte` plus their offset modulo 251.
fn pattern(byte: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| byte ^ (i % 251) as u8).collect()
}

async fn write(cell: &OpenCell, extent: ExtentId, offset: u64, data: &[u8]) -> Result<()> {
    // In two buffers, as a request's descriptors may hold it.
    let (first, second) = data.split_at(data.len() / 2);
    cell.write(extent, offset, &[VolatileSlice::from(first), VolatileSlice::from(second)]).await
}

async fn read(cell: &OpenCell, extent: ExtentId, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut data = vec![0; len];
    let (first, second) = data.split_at_mut(BLOCK.min(len));
    cell.read(extent, offset, &mut [VolatileSliceMut::from(first), VolatileSliceMut::from(second)])
        .await?;
    Ok(data)
}

/// Host metadata work on a private cell cannot put its data into the
/// default arena, even on a reopen that reads a sealed extent.
#[tokio::test(flavor = "multi_thread")]
async fn private_reopen_requires_a_tenant_arena_for_mappings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private");
    let url = format!("memory:///{}", dir.path().file_name().unwrap().to_string_lossy());
    let denied = Opening::here(ArenaChoice::PublicOnly)
        .unwrap()
        .create_kept(&path, 64 << 20, CellOf::New(7), &url)
        .await
        .err()
        .expect("private create");
    assert_eq!(denied.errno(), Some(Errno::EACCES));
    assert!(!path.try_exists().unwrap(), "refused create left a directory");
    let held = Arena::new().unwrap();
    let cell = Opening::here(ArenaChoice::Tenant(held.clone()))
        .unwrap()
        .create_kept(&path, 64 << 20, CellOf::New(7), &url)
        .await
        .unwrap();
    let extent = id(&cell, 1);
    let bytes = pattern(42, BLOCK);
    write(&cell, extent, 0, &bytes).await.unwrap();
    cell.commit(None).await.unwrap();
    drop(cell);
    let denied = Opening::here(ArenaChoice::PublicOnly)
        .unwrap()
        .open(&path)
        .await
        .err()
        .expect("private cell opened in the public arena");
    assert_eq!(denied.errno(), Some(Errno::EACCES));
    let host = Opening::here(ArenaChoice::BypassCache).unwrap().open(&path).await.unwrap();
    assert_eq!(read(&host, extent, 0, BLOCK).await.unwrap(), bytes);
    assert!(cache::find(ArenaId::DEFAULT, extent).is_none());
    let denied = host.create_dax_window(1 << 20, None).err().expect("mapped without an arena");
    assert_eq!(denied.errno(), Some(Errno::EACCES));
    drop(host);
    let tenant =
        Opening::here(ArenaChoice::Tenant(held.clone())).unwrap().open(&path).await.unwrap();
    let _window = tenant.create_dax_window(1 << 20, None).unwrap();
    tenant.map(extent, 0, BLOCK as u64, 0).await.unwrap();
    assert!(cache::find(held.id(), extent).is_some());
    assert!(cache::find(ArenaId::DEFAULT, extent).is_none());
}

/// TASK-50.3: makes a cell directory at `path` of `extents` sealed extents of a MiB each, and
/// opens it in `arena`, with a window mapping them all, read-only.
async fn mapped_extents(path: &Path, extents: u64, arena: &Arc<Arena>) -> (OpenCell, DaxWindow) {
    const EXTENT: u64 = 1 << 20;
    let cell = OpenCell::create(path, 1 << 30).await.unwrap();
    for sequence in 1..=extents {
        write(&cell, id(&cell, sequence), 0, &pattern(sequence as u8, EXTENT as usize))
            .await
            .unwrap();
    }
    cell.commit(None).await.unwrap();
    drop(cell);
    let cell =
        Opening::here(crate::ArenaChoice::Tenant(arena.clone())).unwrap().open(path).await.unwrap();
    let window = cell.create_dax_window(extents * EXTENT, None).unwrap();
    for sequence in 1..=extents {
        cell.map(id(&cell, sequence), 0, EXTENT, (sequence - 1) * EXTENT).await.unwrap();
    }
    (cell, window)
}

/// TASK-602 (board 2600): an extent the guest MAPs over its own range, again and again, as a
/// guest rebinding a file's blocks does, is on its window set once (spec rule registerOnce):
/// its window list had an entry a MAP, every one of them visited by each of its evictions. A
/// window that maps it anew after it unmapped it all is on it once again; one unmapped, off it.
#[tokio::test(flavor = "multi_thread")]
async fn maps_over_an_extents_own_range_put_its_window_on_it_once() {
    const EXTENT: u64 = 1 << 20;
    let dir = tempfile::tempdir().unwrap();
    let held = Arena::new().unwrap();
    let (cell, window) = mapped_extents(&dir.path().join("store"), 2, &held).await;
    for _ in 0..1000 {
        cell.map(id(&cell, 1), 0, EXTENT, 0).await.unwrap();
    }
    block_on(window.fault(0, Access::Read)).unwrap();
    let cached = cache::find(held.id(), id(&cell, 1)).expect("extent 1 cached");
    assert_eq!(cached.windows_held(), 1, "MAPs over its own range");
    // Over the other extent's range, and back.
    cell.map(id(&cell, 1), 0, EXTENT, EXTENT).await.unwrap();
    cell.unmap(0, EXTENT).unwrap();
    cell.map(id(&cell, 1), 0, EXTENT, 0).await.unwrap();
    assert_eq!(cached.windows_held(), 1, "mapped twice, then once");
    cell.unmap(0, 2 * EXTENT).unwrap();
    assert_eq!(cached.windows_held(), 0, "unmapped");
}

/// TASK-77: what a guest asks of its open cell is untrusted: any sequence of its requests, at
/// offsets past the window's end and the extents' or at the ends of a u64, fails or doesn't,
/// and panics nothing, and an extent it can't name reads as it was written. Seeded by
/// proptest, which says the sequence if one fails.
#[test]
fn serves_whatever_a_guest_asks() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    const WINDOW: u64 = 1 << 20;
    /// The first sequence no request names.
    const KEPT: u64 = 1 << 20;
    #[derive(Debug, Clone)]
    enum Request {
        Write(u64, u64, usize),
        Read(u64, u64, usize),
        Map(u64, u64, u64, u64),
        Unmap(u64, u64),
        Commit,
        Free(u64),
        Fork,
    }
    let at = || {
        prop_oneof![
            (0u64..64).prop_map(|page| page * BLOCK as u64),
            0u64..WINDOW,
            (0u64..4096).prop_map(|back| u64::MAX - back),
            any::<u64>(),
        ]
    };
    let sequence = || 0u64..16;
    let bytes = || 0usize..4 * BLOCK;
    // Those an open cell serves: of a few extents, whole blocks and pages, as a guest's are,
    // each of the others' extents, so that what one writes the next finds open, or sealed.
    let ps = page_size();
    let few = || 0u64..4;
    let page = move || (0u64..16).prop_map(move |page| page * ps);
    let request = prop_oneof![
        8 => (few(), page(), 1usize..4).prop_map(|(e, at, n)| Request::Write(e, at, n * BLOCK)),
        8 => (few(), page(), 1u64..4, page())
            .prop_map(move |(e, at, pages, to)| Request::Map(e, at, pages * ps, to)),
        8 => (sequence(), at(), bytes()).prop_map(|(e, at, len)| Request::Write(e, at, len)),
        8 => (sequence(), at(), bytes()).prop_map(|(e, at, len)| Request::Read(e, at, len)),
        8 => (sequence(), at(), at(), at())
            .prop_map(|(e, at, len, to)| Request::Map(e, at, len, to)),
        8 => (at(), at()).prop_map(|(to, len)| Request::Unmap(to, len)),
        8 => Just(Request::Commit),
        8 => sequence().prop_map(Request::Free),
        1 => Just(Request::Fork),
    ];
    let config = Config { cases: 200, failure_persistence: None, ..Config::default() };
    // Each case's requests awaited on the test's runtime, its outermost entry.
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    TestRunner::new(config)
        .run(&proptest::collection::vec(request, 1..64), |requests| {
            runtime.block_on(async {
                // Room for every extent it may open, so that nothing it did may fail a commit.
                let (cell, dir) = cell(1 << 27).await;
                let stage = Arc::new(RunRecordingSecondStage::default());
                let _window = cell.create_dax_window(WINDOW, Some(stage)).unwrap();
                let kept = id(&cell, KEPT);
                write(&cell, kept, 0, &pattern(9, BLOCK)).await.unwrap();
                cell.commit(None).await.unwrap();
                let mut forks = (1u64..).map(|fork| (dir.path().join(fork.to_string()), fork));
                for request in requests {
                    let extent = |sequence| id(&cell, sequence);
                    // Failing or not as it may: what it may not do is panic.
                    let _ = match request {
                        Request::Write(e, at, len) => {
                            write(&cell, extent(e), at, &vec![1; len]).await
                        }
                        Request::Read(e, at, len) => {
                            read(&cell, extent(e), at, len).await.map(drop)
                        }
                        Request::Map(e, at, len, to) => cell.map(extent(e), at, len, to).await,
                        Request::Unmap(to, len) => cell.unmap(to, len),
                        Request::Commit => cell.commit(None).await,
                        Request::Free(e) => cell.free(extent(e)),
                        Request::Fork => {
                            let (path, fork) = forks.next().unwrap();
                            cell.fork_to(
                                path,
                                crate::CellId { id: cell.cell().id + fork, ..cell.cell() },
                            )
                            .await
                            .map_err(|_| Errno::EIO)
                        }
                    };
                }
                // Nor leave a commit it can't make: a wedged open cell's guest gets nothing
                // more done.
                prop_assert_eq!(cell.commit(None).await, Ok(()));
                prop_assert_eq!(read(&cell, kept, 0, BLOCK).await, Ok(pattern(9, BLOCK)));
                Ok(())
            })
        })
        .unwrap();
}

/// A second stage recording the runs it maps: their offsets and lengths.
#[derive(Default)]
struct RunRecordingSecondStage(std::sync::Mutex<Vec<(u64, u64)>>);

impl SecondStage for RunRecordingSecondStage {
    fn map(&self, offset: u64, _: PhysLocation, len: u64) {
        self.0.lock().unwrap().push((offset, len));
    }

    fn unmap(&self, _: u64, _: u64, _: crate::dax::Private) {}
}

fn incompressible(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = bytes.len().min(len - out.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

/// TASK-702.3: a fork of a version opened for a guest fetches what its tenant's evidence of the
/// version predicts into the host's cache, ahead of its guest: the parts of the extents its
/// open cell holds alone, not those of one the version holds and the fork freed. Its guest's
/// boot is measured against the prediction.
#[tokio::test(flavor = "multi_thread")]
async fn forks_of_a_version_fetch_their_prediction_ahead() {
    use bucket_cell::evidence::UNIT;
    let (base, dir) = cell(64 << 20).await;
    let extent = id(&base, 1);
    // Incompressible so the 4-part extent stays larger than the 64 KiB tail GET and exercises
    // selective per-part prefetching of only the two predicted units (board 16871).
    write(&base, extent, 0, &incompressible(5, 4 * UNIT as usize)).await.unwrap();
    // An extent the version holds, which the second fork frees.
    let freed = id(&base, 2);
    write(&base, freed, 0, &pattern(6, UNIT as usize)).await.unwrap();
    base.commit(None).await.unwrap();
    let at = dir.path().join("version");
    base.uploaded_version_at(&at).await.unwrap();
    drop(base);
    let version =
        Opening::here(crate::ArenaChoice::PublicOnly).unwrap().for_host().open(&at).await.unwrap();
    let fork = async |name: &str| {
        let path = dir.path().join(name);
        version.fork_to(&path, host_cell::named(5)).await.unwrap();
        path
    };
    let (first, second) = (fork("first").await, fork("second").await);

    // The first boot reads two of the extent's units, and the other extent's.
    let tenant = ArenaChoice::Tenant(Arena::new().unwrap());
    let one = Opening::here(tenant.clone()).unwrap().open(&first).await.unwrap();
    let now = std::time::Instant::now();
    let at = |ms| now + std::time::Duration::from_millis(ms);
    one.guest_read(extent, 3 * UNIT, 1, at(1));
    one.guest_read(extent, UNIT, 1, at(2));
    one.guest_read(freed, 0, 1, at(3));
    one.close().await;
    let worked_on =
        Opening::here(ArenaChoice::BypassCache).unwrap().for_host().open(&second).await.unwrap();
    worked_on.free(freed).unwrap();
    worked_on.commit(None).await.unwrap();
    worked_on.close().await;

    // The next, opened where the host keeps the parts it fetches, fetches the two ahead.
    crate::evidence::forget();
    let cache = bucket_cell::cache::Cache::open(&dir.path().join("cache"), 1 << 30).await.unwrap();
    let cache = Arc::new(cache);
    let mut opening = Opening::here(tenant).unwrap();
    opening.keeping.cache = Some(cache.clone());
    let before = stats::stats();
    let two = OpenCell::open_with(&second, opening).await.unwrap();
    two.evidence().unwrap().prefetched().await;
    assert_eq!(stats::stats().since(&before).prefetches, 2);
    assert_ne!(cache.bytes(), 0);

    // Its boot reads one of them, and a unit not predicted.
    two.guest_read(extent, 3 * UNIT, 1, at(1));
    two.guest_read(extent, 2 * UNIT, 1, at(2));
    two.close().await;
    let counted = stats::stats().since(&before);
    let measured = (
        counted.predicted_units,
        counted.predicted_read,
        counted.predicted_unread,
        counted.read_unpredicted,
    );
    // Its prediction's units are those it read, and those it did not (board 16968).
    assert_eq!(measured, (3, 1, 2, 1));
    version.close().await;
}

/// Board 18895: `OpenCell::create_at_version` (used by `cladefs_fskit`) must hold a keeper under
/// `<C>refs/<at>/`. Once the version is dropped, the extent freed, and the parent cell
/// checkpointed and collected, reading from the still-open version must still succeed.
#[tokio::test(flavor = "multi_thread")]
async fn create_at_version_holds_keeper_against_drop_and_gc() {
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    let dir = tempfile::tempdir().unwrap();
    let mem = Arc::new(object_store::memory::InMemory::new());
    let bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem, ""))));
    let url = format!("memory:///board-18895-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket(&url, bucket.clone());

    let base_path = dir.path().join("base");
    let base = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .create_kept(&base_path, 64 << 20, CellOf::New(0), &url)
        .await
        .unwrap();
    let extent = id(&base, 1);
    let bytes = pattern(7, BLOCK);
    write(&base, extent, 0, &bytes).await.unwrap();
    base.commit(None).await.unwrap();

    let ver_path = dir.path().join("version");
    let vid = base.uploaded_version_at(&ver_path).await.unwrap();
    let version =
        Opening::here(ArenaChoice::BypassCache).unwrap().for_host().open(&ver_path).await.unwrap();
    assert_eq!(read(&version, extent, 0, BLOCK).await.unwrap(), bytes);

    // Drop the version, free its extent, checkpoint past it, and run a collector pass while
    // `version` is still open. A compliant version reader must hold a keeper under `<C>refs/<at>/`
    // so neither the collector nor writer inline cleanup deletes its segments.
    base.drop_versions(&std::collections::BTreeSet::from([vid])).await.unwrap();
    base.free(extent).unwrap();
    base.commit(None).await.unwrap();
    crate::test_checkpoints::checkpointed(&base, &bucket).await;
    base.make_uploaded().await.unwrap();
    bucket_cell::collector::collect_cell(bucket.as_ref(), base.cell(), 1).await.unwrap();

    assert_eq!(
        read(&version, extent, 0, BLOCK).await.unwrap(),
        bytes,
        "board 18895: live OpenCell::create_at_version lost its extent to GC after version drop"
    );
    version.close().await;
    base.close().await;
}

/// Board 18895: `OpenCell::fork_local` must hand its version keeper into the unborn child's
/// `parent_hold` so closing the parent version reader while `making_fork` is still in flight
/// still protects the parent's origin against version drop + GC; once the child closes, the
/// keeper is released and GC reclaims the dropped origin.
#[tokio::test(flavor = "multi_thread")]
async fn fork_local_holds_keeper_against_drop_and_gc() {
    use bucket_cell::Bucket as _;
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    let dir = tempfile::tempdir().unwrap();
    let mem = Arc::new(object_store::memory::InMemory::new());
    let bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem, ""))));
    let url = format!("memory:///board-18895-fork-local-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket(&url, bucket.clone());

    let base_path = dir.path().join("base");
    let base = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .create_kept(&base_path, 64 << 20, CellOf::New(0), &url)
        .await
        .unwrap();
    let extent = id(&base, 1);
    let bytes = pattern(7, BLOCK);
    write(&base, extent, 0, &bytes).await.unwrap();
    base.commit(None).await.unwrap();

    let ver_path = dir.path().join("version");
    let vid = base.uploaded_version_at(&ver_path).await.unwrap();
    let version =
        Opening::here(ArenaChoice::BypassCache).unwrap().for_host().open(&ver_path).await.unwrap();
    let pin_key = version.version_pin_key().expect("at-version open must hold a reader pin");
    assert!(bucket.head(&pin_key).await.is_ok(), "reader pin must exist in bucket");

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let entered_tx = std::sync::Mutex::new(Some(entered_tx));
    let release_rx = std::sync::Mutex::new(release_rx);
    struct ReleaseGuard(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                // Best-effort wake on test exit or panic.
                let _ = tx.send(());
            }
            fail::remove("upload::making_fork");
        }
    }
    let release_guard = ReleaseGuard(Some(release_tx));
    fail::cfg_callback("upload::making_fork", move || {
        if let Some(tx) = entered_tx.lock().unwrap().take() {
            // Receiver may already be gone on failure.
            let _ = tx.send(());
        }
        // Test releases the failpoint when ready.
        let _ = release_rx.lock().unwrap().recv_timeout(std::time::Duration::from_secs(30));
    })
    .unwrap();

    let child_path = dir.path().join("child");
    let child_id = host_cell::new_cell(&bucket, base.cell().tenant).await.unwrap();
    let child_opening = Opening::here(ArenaChoice::BypassCache).unwrap().for_host();
    let child = version.fork_local(&child_path, (child_id, None), child_opening).await.unwrap();
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("background fork making never reached upload::making_fork");

    // Closing the parent version reader while the unborn child's fork making is still paused
    // must keep the reader pin alive via the child's `parent_hold`.
    version.close().await;
    assert!(
        bucket.head(&pin_key).await.is_ok(),
        "reader pin must stay alive while provisional fork_local child holds it"
    );

    base.drop_versions(&std::collections::BTreeSet::from([vid])).await.unwrap();
    base.free(extent).unwrap();
    base.commit(None).await.unwrap();
    crate::test_checkpoints::checkpointed(&base, &bucket).await;
    base.make_uploaded().await.unwrap();
    bucket_cell::collector::collect_cell(bucket.as_ref(), base.cell(), 1).await.unwrap();

    assert_eq!(
        read(&child, extent, 0, BLOCK).await.unwrap(),
        bytes,
        "board 18895: live OpenCell::fork_local child lost its parent extent to GC after version drop"
    );

    drop(release_guard);
    child.close().await;
    // Wait briefly for the background PinKeeper task to finish releasing the pin after the last
    // `parent_hold` drops.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while bucket.head(&pin_key).await.is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "reader pin {pin_key} was not released after fork_local child closed"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    base.close().await;
}

/// Board 18895: closing an at-version `OpenCell` cleanly deletes its reader pin before `close`
/// returns so a subsequent collector pass reclaims the dropped version's segments.
#[tokio::test(flavor = "multi_thread")]
async fn create_at_version_clean_close_removes_keeper_and_allows_reclaim() {
    use bucket_cell::Bucket as _;
    use bucket_cell::layout::{self, Kind};
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    let dir = tempfile::tempdir().unwrap();
    let mem = Arc::new(object_store::memory::InMemory::new());
    let bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem, ""))));
    let url = format!("memory:///board-18895-close-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket(&url, bucket.clone());

    let base_path = dir.path().join("base");
    let base = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .create_kept(&base_path, 64 << 20, CellOf::New(0), &url)
        .await
        .unwrap();
    let extent = id(&base, 1);
    let bytes = pattern(11, BLOCK);
    write(&base, extent, 0, &bytes).await.unwrap();
    base.commit(None).await.unwrap();

    let ver_path = dir.path().join("version");
    let vid = base.uploaded_version_at(&ver_path).await.unwrap();
    let version =
        Opening::here(ArenaChoice::BypassCache).unwrap().for_host().open(&ver_path).await.unwrap();
    let pin_key = version.version_pin_key().expect("at-version open must hold a reader pin");
    assert!(
        matches!(layout::kind(&pin_key), Kind::ReaderPin { parent, .. } if parent == base.cell()),
        "unexpected keeper key: {pin_key}"
    );
    assert!(bucket.head(&pin_key).await.is_ok(), "reader pin must exist while open");

    base.drop_versions(&std::collections::BTreeSet::from([vid])).await.unwrap();
    base.free(extent).unwrap();
    base.commit(None).await.unwrap();
    crate::test_checkpoints::checkpointed(&base, &bucket).await;
    base.make_uploaded().await.unwrap();

    // Count segments before and after close + GC.
    bucket_cell::collector::collect_cell(bucket.as_ref(), base.cell(), 1).await.unwrap();
    let segs_while_open: Vec<_> = bucket
        .list(&base.cell().prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|m| matches!(layout::kind(&m.key), Kind::Segment { .. }))
        .map(|m| m.key)
        .collect();
    assert_eq!(read(&version, extent, 0, BLOCK).await.unwrap(), bytes);

    // Clean close must delete the pin synchronously before returning.
    version.close().await;
    assert!(
        bucket.head(&pin_key).await.is_err(),
        "reader pin {pin_key} must be deleted before OpenCell::close returns"
    );

    // Next collector pass reclaims the dropped version's dead segment.
    bucket_cell::collector::collect_cell(bucket.as_ref(), base.cell(), 2).await.unwrap();
    let segs_after_close: Vec<_> = bucket
        .list(&base.cell().prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|m| matches!(layout::kind(&m.key), Kind::Segment { .. }))
        .map(|m| m.key)
        .collect();
    assert!(
        segs_after_close.len() < segs_while_open.len(),
        "dropped origin segment must be reclaimed after clean close: before={segs_while_open:?}, after={segs_after_close:?}"
    );
    base.close().await;
}

/// Board 18895: opening a version must fail hard (no fallback to an unheld read) when the bucket
/// cannot write a reader pin — both on buckets gated below `STORAGE_READER_PINS` (`ENOTSUP`) and
/// on a read-only bucket handle that refuses writes.
#[tokio::test(flavor = "multi_thread")]
async fn create_at_version_refuses_unwritable_and_ungated_buckets() {
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    use futures::stream::BoxStream;
    use object_store::path::Path as ObjPath;
    use object_store::{
        CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
        PutMultipartOptions, PutOptions, PutPayload, PutResult,
    };

    #[derive(Debug)]
    struct ReadOnlyStore {
        inner: Arc<dyn ObjectStore>,
        refused_paths: std::sync::Mutex<Vec<String>>,
    }

    impl std::fmt::Display for ReadOnlyStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "ReadOnlyStore({})", self.inner)
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for ReadOnlyStore {
        async fn put_opts(
            &self,
            location: &ObjPath,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<PutResult> {
            // Allow the one-time conditional-write capability probe so the open reaches
            // `ReaderPin::acquire` and fails hard on the keeper write itself.
            if location.as_ref().starts_with("probe/") {
                return self.inner.put_opts(location, payload, opts).await;
            }
            self.refused_paths.lock().unwrap().push(location.to_string());
            Err(object_store::Error::PermissionDenied {
                path: location.to_string(),
                source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "read-only")
                    .into(),
            })
        }
        async fn put_multipart_opts(
            &self,
            location: &ObjPath,
            _opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn MultipartUpload>> {
            self.refused_paths.lock().unwrap().push(location.to_string());
            Err(object_store::Error::PermissionDenied {
                path: location.to_string(),
                source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "read-only")
                    .into(),
            })
        }
        async fn get_opts(
            &self,
            location: &ObjPath,
            options: GetOptions,
        ) -> object_store::Result<GetResult> {
            self.inner.get_opts(location, options).await
        }
        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<ObjPath>>,
        ) -> BoxStream<'static, object_store::Result<ObjPath>> {
            use futures::StreamExt as _;
            use object_store::ObjectStoreExt as _;
            let inner = self.inner.clone();
            locations
                .then(move |loc| {
                    let inner = inner.clone();
                    async move {
                        let path = loc?;
                        if path.as_ref().starts_with("probe/") {
                            return inner.delete(&path).await.map(|()| path);
                        }
                        Err(object_store::Error::PermissionDenied {
                            path: path.to_string(),
                            source: std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "read-only",
                            )
                            .into(),
                        })
                    }
                })
                .boxed()
        }
        fn list(
            &self,
            prefix: Option<&ObjPath>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.inner.list(prefix)
        }
        async fn list_with_delimiter(
            &self,
            prefix: Option<&ObjPath>,
        ) -> object_store::Result<ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }
        async fn copy_opts(
            &self,
            _from: &ObjPath,
            to: &ObjPath,
            _options: CopyOptions,
        ) -> object_store::Result<()> {
            Err(object_store::Error::PermissionDenied {
                path: to.to_string(),
                source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "read-only")
                    .into(),
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mem: Arc<dyn ObjectStore> = Arc::new(object_store::memory::InMemory::new());
    let rw_bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem.clone(), ""))));
    let rw_url = format!("memory:///board-18895-rw-{:p}", Arc::as_ptr(&rw_bucket));
    crate::host_cell::use_bucket(&rw_url, rw_bucket.clone());

    let base_path = dir.path().join("base");
    let base = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .create_kept(&base_path, 64 << 20, CellOf::New(0), &rw_url)
        .await
        .unwrap();
    let extent = id(&base, 1);
    write(&base, extent, 0, &pattern(13, BLOCK)).await.unwrap();
    base.commit(None).await.unwrap();
    let vid = base.make_version(None).await.unwrap();
    base.make_uploaded().await.unwrap();
    let cell = base.cell();
    let kind = base.kind().unwrap();
    let desc = local_cell::Description { block_size: BLOCK as u32, capacity: 64 << 20, cell };

    // (a) Read-only bucket handle refusing PUT must fail the open rather than fall back.
    let ro_inner = Arc::new(ReadOnlyStore {
        inner: mem.clone(),
        refused_paths: std::sync::Mutex::new(Vec::new()),
    });
    let ro_store: Arc<dyn ObjectStore> = ro_inner.clone();
    let ro_bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(ro_store, ""))));
    let ro_url = format!("memory:///board-18895-ro-{:p}", Arc::as_ptr(&ro_bucket));
    crate::host_cell::use_bucket(&ro_url, ro_bucket);
    let ro_ver = dir.path().join("ver-ro");
    host_fs::may_block(|| OpenCell::create_at_version(&ro_ver, (&ro_url, kind), desc, vid))
        .unwrap();
    let ro_err = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .open(&ro_ver)
        .await
        .err()
        .expect("opening a version on a read-only bucket must fail hard");
    assert_eq!(
        ro_err.errno(),
        Some(Errno::EACCES),
        "expected EACCES on read-only bucket pin refusal, got {ro_err:?}"
    );
    let refused = ro_inner.refused_paths.lock().unwrap().clone();
    assert!(
        refused.iter().any(|p| p.contains("/refs/")),
        "expected open to fail at reader-pin PUT under refs/, refused paths: {refused:?}"
    );

    // (b) Bucket gated below STORAGE_READER_PINS must fail with ENOTSUP (FormatGated).
    let old_bucket = Arc::new(RoutedBucket::unrouted(Arc::new(
        ObjectBucket::new(mem, "")
            .with_ratchet(bucket_cell::testing::ratchet_at(bucket_cell::layout::STORAGE_WAL)),
    )));
    let old_url = format!("memory:///board-18895-old-{:p}", Arc::as_ptr(&old_bucket));
    crate::host_cell::use_bucket(&old_url, old_bucket);
    let old_ver = dir.path().join("ver-old");
    host_fs::may_block(|| OpenCell::create_at_version(&old_ver, (&old_url, kind), desc, vid))
        .unwrap();
    let old_err = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .open(&old_ver)
        .await
        .err()
        .expect("opening a version below STORAGE_READER_PINS must fail hard");
    assert_eq!(
        old_err.errno(),
        Some(Errno::ENOTSUP),
        "expected ENOTSUP below STORAGE_READER_PINS, got {old_err:?}"
    );

    base.close().await;
}

/// Board 18895: an at-version open racing `drop_versions` must check the trusted head AFTER
/// writing its reader pin; if the version was dropped before the post-pin check, the open must
/// release its pin and fail with `ENOENT` rather than return a handle over a doomed origin.
#[tokio::test(flavor = "multi_thread")]
async fn create_at_version_race_with_drop_holds_or_fails_never_reads_garbage() {
    use bucket_cell::Bucket as _;
    use bucket_cell::layout::{self, Kind};
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    let dir = tempfile::tempdir().unwrap();
    let mem = Arc::new(object_store::memory::InMemory::new());
    let bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem, ""))));
    let url = format!("memory:///board-18895-race-{:p}", Arc::as_ptr(&bucket));
    crate::host_cell::use_bucket(&url, bucket.clone());

    let base_path = dir.path().join("base");
    let base = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .create_kept(&base_path, 64 << 20, CellOf::New(0), &url)
        .await
        .unwrap();
    let extent = id(&base, 1);
    let bytes = pattern(19, BLOCK);
    write(&base, extent, 0, &bytes).await.unwrap();
    base.commit(None).await.unwrap();

    let ver_path = dir.path().join("ver-race");
    let vid = base.uploaded_version_at(&ver_path).await.unwrap();

    // Pause right after ReaderPin::acquire and before the post-pin `states::trusted_waiting`.
    let (pinned_tx, pinned_rx) = std::sync::mpsc::channel::<()>();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let pinned_tx = std::sync::Mutex::new(Some(pinned_tx));
    let resume_rx = std::sync::Mutex::new(resume_rx);
    struct RaceGuard(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for RaceGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                // Best-effort wake on test exit or panic.
                let _ = tx.send(());
            }
            fail::remove("upload::version_after_pin");
        }
    }
    let race_guard = RaceGuard(Some(resume_tx));
    fail::cfg_callback("upload::version_after_pin", move || {
        if let Some(tx) = pinned_tx.lock().unwrap().take() {
            // Receiver may already be gone on failure.
            let _ = tx.send(());
        }
        // Test releases the failpoint once drop_versions has completed.
        let _ = resume_rx.lock().unwrap().recv_timeout(std::time::Duration::from_secs(30));
    })
    .unwrap();

    let open_path = ver_path.clone();
    let opener = tokio::spawn(async move {
        Opening::here(ArenaChoice::BypassCache).unwrap().for_host().open(&open_path).await
    });
    pinned_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("version open never reached upload::version_after_pin");

    // While paused after pin write, drop the version on the writer.
    base.drop_versions(&std::collections::BTreeSet::from([vid])).await.unwrap();
    drop(race_guard);

    let err = opener
        .await
        .unwrap()
        .err()
        .expect("open whose version was dropped before post-pin check must fail");
    assert_eq!(err.errno(), Some(Errno::ENOENT), "expected ENOENT after drop race, got {err:?}");

    // The failed open must have released its unverified pin immediately.
    let leftover_pins: Vec<_> = bucket
        .list(&base.cell().prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|m| matches!(layout::kind(&m.key), Kind::ReaderPin { .. }))
        .collect();
    assert!(leftover_pins.is_empty(), "failed version open leaked reader pins: {leftover_pins:?}");
    base.close().await;
}

/// Review 1478 #6349: cancelling an at-version open via `caller::detached` after `ReaderPin`
/// PUT succeeds and while `states::trusted_waiting` is pending must still delete the pin in
/// `Shared::wind_up` instead of stranding it until stale-pin reaping.
#[tokio::test(flavor = "multi_thread")]
async fn create_at_version_cancel_after_pin_releases_keeper() {
    use bucket_cell::Bucket as _;
    use bucket_cell::layout::{self, Kind};
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    use futures::stream::BoxStream;
    use object_store::{
        CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
        PutMultipartOptions, PutOptions, PutPayload, PutResult, path::Path as ObjPath,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct PauseAfterPinStore {
        inner: Arc<dyn ObjectStore>,
        pause_get: AtomicBool,
        head_paused: tokio::sync::watch::Sender<bool>,
        release_get: tokio::sync::watch::Receiver<bool>,
    }

    impl std::fmt::Display for PauseAfterPinStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "PauseAfterPinStore({})", self.inner)
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for PauseAfterPinStore {
        async fn put_opts(
            &self,
            location: &ObjPath,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<PutResult> {
            let res = self.inner.put_opts(location, payload, opts).await?;
            if matches!(layout::kind(location.as_ref()), Kind::ReaderPin { .. }) {
                self.pause_get.store(true, Ordering::Release);
            }
            Ok(res)
        }
        async fn put_multipart_opts(
            &self,
            location: &ObjPath,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn MultipartUpload>> {
            self.inner.put_multipart_opts(location, opts).await
        }
        async fn get_opts(
            &self,
            location: &ObjPath,
            options: GetOptions,
        ) -> object_store::Result<GetResult> {
            if self.pause_get.load(Ordering::Acquire)
                && matches!(layout::kind(location.as_ref()), Kind::Head { .. })
            {
                // Signal that `states::trusted_waiting` is now actively pending after pin PUT.
                let _ = self.head_paused.send(true);
                let mut rx = self.release_get.clone();
                // Wait until cancelled or released by the test.
                let _ = rx.wait_for(|&go| go).await;
            }
            self.inner.get_opts(location, options).await
        }
        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<ObjPath>>,
        ) -> BoxStream<'static, object_store::Result<ObjPath>> {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&ObjPath>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.inner.list(prefix)
        }
        async fn list_with_delimiter(
            &self,
            prefix: Option<&ObjPath>,
        ) -> object_store::Result<ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }
        async fn copy_opts(
            &self,
            from: &ObjPath,
            to: &ObjPath,
            options: CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, options).await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mem: Arc<dyn ObjectStore> = Arc::new(object_store::memory::InMemory::new());
    let (head_paused_tx, mut head_paused_rx) = tokio::sync::watch::channel(false);
    let (release_get_tx, release_get_rx) = tokio::sync::watch::channel(false);
    let wrapped: Arc<dyn ObjectStore> = Arc::new(PauseAfterPinStore {
        inner: mem.clone(),
        pause_get: AtomicBool::new(false),
        head_paused: head_paused_tx,
        release_get: release_get_rx,
    });
    let rw_bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem, ""))));
    let rw_url = format!("memory:///review-1478-cancel-rw-{:p}", Arc::as_ptr(&rw_bucket));
    crate::host_cell::use_bucket(&rw_url, rw_bucket.clone());

    let paused_bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(wrapped, ""))));
    let paused_url =
        format!("memory:///review-1478-cancel-paused-{:p}", Arc::as_ptr(&paused_bucket));
    crate::host_cell::use_bucket(&paused_url, paused_bucket);

    let base_path = dir.path().join("base");
    let base = Opening::here(ArenaChoice::BypassCache)
        .unwrap()
        .for_host()
        .create_kept(&base_path, 64 << 20, CellOf::New(0), &rw_url)
        .await
        .unwrap();
    let extent = id(&base, 1);
    write(&base, extent, 0, &pattern(23, BLOCK)).await.unwrap();
    base.commit(None).await.unwrap();
    let vid = base.make_version(None).await.unwrap();
    base.make_uploaded().await.unwrap();
    let cell = base.cell();
    let kind = base.kind().unwrap();
    let desc = local_cell::Description { block_size: BLOCK as u32, capacity: 64 << 20, cell };

    let ver_path = dir.path().join("ver-cancel");
    host_fs::may_block(|| OpenCell::create_at_version(&ver_path, (&paused_url, kind), desc, vid))
        .unwrap();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let open_path = ver_path.clone();
    let detached = crate::caller::detached(async move {
        let res =
            Opening::here(ArenaChoice::BypassCache).unwrap().for_host().open(&open_path).await;
        // Signal completion so the test waits for `wind_up` to finish.
        let _ = done_tx.send(());
        res
    });

    // Wait until `ReaderPin::acquire` has written its pin and `trusted_waiting` is blocked.
    // Box-pin (not stack `pin!`) so `drop(detached)` actually drops the future and triggers
    // `caller::cancelled()`.
    let mut detached = Box::pin(detached);
    tokio::select! {
        res = head_paused_rx.wait_for(|&paused| paused) => { res.unwrap(); }
        res = &mut detached => panic!(
            "open finished before pausing after pin: {:?}",
            res.map(|r| r.map(|_| ()))
        ),
    }
    let pins_before_cancel: Vec<_> = rw_bucket
        .list(&cell.prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|m| matches!(layout::kind(&m.key), Kind::ReaderPin { .. }))
        .collect();
    assert_eq!(pins_before_cancel.len(), 1, "expected acquired pin before cancel");

    // Drop the detached handle to trigger `caller::cancelled()` while `trusted_waiting` is pending.
    drop(detached);
    done_rx.await.unwrap();
    // Unblock any dropped waiter cleanly.
    let _ = release_get_tx.send(true);

    let leftover_pins: Vec<_> = rw_bucket
        .list(&cell.prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|m| matches!(layout::kind(&m.key), Kind::ReaderPin { .. }))
        .collect();
    assert!(
        leftover_pins.is_empty(),
        "cancelled version open must release its acquired pin in wind_up: {leftover_pins:?}"
    );
    base.close().await;
}

/// Review 1478 #6353: read-only version inspection (`inspect_for_read_on`) writes no keeper; if
/// the named version is dropped and its recovery objects are reclaimed between reading the head
/// and recovering the version state, it must recheck the trusted head and report `VersionDropped`
/// (`ENOENT`) rather than a spurious lost-recovery error.
#[tokio::test(flavor = "multi_thread")]
async fn inspect_for_read_version_race_with_drop_and_gc_returns_version_dropped() {
    use bucket_cell::collector::Collector;
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    use futures::stream::BoxStream;
    use object_store::{
        CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
        PutMultipartOptions, PutOptions, PutPayload, PutResult, path::Path as ObjPath,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct PauseRecoveryStore {
        inner: Arc<dyn ObjectStore>,
        armed: AtomicBool,
        paused: tokio::sync::watch::Sender<bool>,
        resume: tokio::sync::watch::Receiver<bool>,
    }

    impl std::fmt::Display for PauseRecoveryStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "PauseRecoveryStore({})", self.inner)
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for PauseRecoveryStore {
        async fn put_opts(
            &self,
            location: &ObjPath,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<PutResult> {
            self.inner.put_opts(location, payload, opts).await
        }
        async fn put_multipart_opts(
            &self,
            location: &ObjPath,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn MultipartUpload>> {
            self.inner.put_multipart_opts(location, opts).await
        }
        async fn get_opts(
            &self,
            location: &ObjPath,
            options: GetOptions,
        ) -> object_store::Result<GetResult> {
            let path = location.as_ref();
            if self.armed.load(Ordering::Acquire)
                && matches!(
                    bucket_cell::layout::kind(path),
                    bucket_cell::layout::Kind::Segment { .. }
                        | bucket_cell::layout::Kind::Checkpoint { .. }
                )
                && self.armed.swap(false, Ordering::AcqRel)
            {
                // Signal that recovery is paused before reading the version's segment/checkpoint.
                let _ = self.paused.send(true);
                let mut rx = self.resume.clone();
                // Wait for the test to drop the version and run GC before resuming.
                let _ = rx.wait_for(|&go| go).await;
            }
            self.inner.get_opts(location, options).await
        }
        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<ObjPath>>,
        ) -> BoxStream<'static, object_store::Result<ObjPath>> {
            self.inner.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&ObjPath>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.inner.list(prefix)
        }
        async fn list_with_delimiter(
            &self,
            prefix: Option<&ObjPath>,
        ) -> object_store::Result<ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }
        async fn copy_opts(
            &self,
            from: &ObjPath,
            to: &ObjPath,
            options: CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, options).await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mem: Arc<dyn ObjectStore> = Arc::new(object_store::memory::InMemory::new());
    let (paused_tx, mut paused_rx) = tokio::sync::watch::channel(false);
    let (resume_tx, resume_rx) = tokio::sync::watch::channel(false);
    let pause_store = Arc::new(PauseRecoveryStore {
        inner: mem.clone(),
        armed: AtomicBool::new(false),
        paused: paused_tx,
        resume: resume_rx,
    });
    let rw_bucket = Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(mem, ""))));
    let rw_url = format!("memory:///review-1478-inspect-rw-{:p}", Arc::as_ptr(&rw_bucket));
    crate::host_cell::use_bucket(&rw_url, rw_bucket.clone());

    let inspect_store: Arc<dyn ObjectStore> = pause_store.clone();
    let inspect_bucket =
        Arc::new(RoutedBucket::unrouted(Arc::new(ObjectBucket::new(inspect_store, ""))));
    let inspect_url =
        format!("memory:///review-1478-inspect-ro-{:p}", Arc::as_ptr(&inspect_bucket));
    crate::host_cell::use_bucket(&inspect_url, inspect_bucket);

    let base_path = dir.path().join("base");
    let mut keeping = crate::host_cell::keeping().unwrap();
    keeping.checkpoint_every = 1;
    let base = Opening::keeping(keeping, ArenaChoice::BypassCache)
        .for_host()
        .create_kept(&base_path, 64 << 20, CellOf::New(0), &rw_url)
        .await
        .unwrap();
    let e1 = id(&base, 1);
    let e2 = id(&base, 2);
    write(&base, e1, 0, &pattern(31, BLOCK)).await.unwrap();
    base.commit(None).await.unwrap();
    let vid = base.make_version(None).await.unwrap();
    base.make_uploaded().await.unwrap();
    let cell = base.cell();
    let kind = base.kind().unwrap();
    let desc = local_cell::Description { block_size: BLOCK as u32, capacity: 64 << 20, cell };

    let ver_path = dir.path().join("ver-inspect");
    host_fs::may_block(|| OpenCell::create_at_version(&ver_path, (&inspect_url, kind), desc, vid))
        .unwrap();

    // Arm pause on the first recovery segment/checkpoint GET inside `inspect_for_read_on`.
    pause_store.armed.store(true, Ordering::Release);
    let inspect_path = ver_path.clone();
    let inspector = tokio::spawn(async move {
        let host = crate::Host::process();
        let keeping = crate::host_cell::keeping_on(host).unwrap();
        crate::host_cell::inspect_on(host, &inspect_path, keeping).await
    });
    paused_rx.wait_for(|&p| p).await.unwrap();

    // While inspection is paused mid-recovery, drop `vid`, free `e1`, checkpoint `e2`, and GC.
    base.drop_versions(&std::collections::BTreeSet::from([vid])).await.unwrap();
    base.free(e1).unwrap();
    write(&base, e2, 0, &pattern(32, BLOCK)).await.unwrap();
    base.commit(None).await.unwrap();
    base.make_uploaded().await.unwrap();
    base.close().await;
    let mut gc = Collector::new();
    let _ = gc.collect(&*rw_bucket, 1).await.unwrap();

    // Release paused recovery GET so `inspect_for_read_on` observes missing recovery object.
    let _ = resume_tx.send(true);
    let err = inspector
        .await
        .unwrap()
        .err()
        .expect("inspecting a dropped and reclaimed version must fail");
    assert!(
        matches!(err, local_cell::upload::Failure::VersionDropped),
        "expected Failure::VersionDropped when version is reclaimed mid-inspect, got {err:?}"
    );
}

/// Board 19043: when one fork of a shared version frees an inherited extent (and commits+uploads
/// the free so it no longer holds it in `extents` or `kept`), a speculative `read_ahead` on the
/// live `CachedExtent` (matching `evidence::ahead` inserting past its recheck) snaps `holders`
/// before a sibling fork registers and faults on the same `Filling` slot. The sibling's demand
/// fault must retry and succeed instead of inheriting `ENOENT`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fork_freeing_inherited_extent_during_read_ahead_does_not_fail_sibling() {
    use bucket_cell::evidence::UNIT;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};

    struct ClearFailpoint(&'static str);
    impl Drop for ClearFailpoint {
        fn drop(&mut self) {
            fail::remove(self.0);
        }
    }

    let (base, dir) = cell(64 << 20).await;
    let extent = id(&base, 1);
    let data = incompressible(9, UNIT as usize);
    write(&base, extent, 0, &data).await.unwrap();
    base.commit(None).await.unwrap();
    let at = dir.path().join("version");
    base.uploaded_version_at(&at).await.unwrap();
    drop(base);

    let version =
        Opening::here(crate::ArenaChoice::PublicOnly).unwrap().for_host().open(&at).await.unwrap();
    let fork_a_path = dir.path().join("fork_a");
    let fork_b_path = dir.path().join("fork_b");
    version.fork_to(&fork_a_path, host_cell::named(5)).await.unwrap();
    version.fork_to(&fork_b_path, host_cell::named(5)).await.unwrap();
    version.close().await;

    let tenant = ArenaChoice::Tenant(Arena::new().unwrap());
    let fork_a = Opening::here(tenant.clone()).unwrap().open(&fork_a_path).await.unwrap();
    let fork_b = Opening::here(tenant).unwrap().open(&fork_b_path).await.unwrap();

    // Free + commit + upload + trim on `fork_a` FIRST so `fork_a` no longer holds `extent`
    // locally or in `kept`, then insert a live `CachedExtent` with `fork_a` as sole holder
    // (as `evidence::ahead` racing `free()` does).
    fork_a.free(extent).unwrap();
    fork_a.commit(None).await.unwrap();
    let committed = fork_a.make_local().await.unwrap();
    fork_a.uploaded(committed).await.unwrap();
    fork_a.commit(None).await.unwrap();
    let cached_a =
        fork_a.arenas.cached(&fork_a.local, fork_a.fetcher.clone(), extent, UNIT).await.unwrap();

    // Pause `fork_a`'s first `StoredExtent::fill` right after it snapshots `holders.open()` =
    // `[fork_a]`, so `fork_b` deterministically registers and waits on the same `Filling` slot.
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let fired = Arc::new(AtomicBool::new(false));
    let gate_cb = gate.clone();
    let fired_cb = fired.clone();
    let _clear = ClearFailpoint("cache::stored_extent_after_holders");
    fail::cfg_callback("cache::stored_extent_after_holders", move || {
        if !fired_cb.swap(true, Ordering::AcqRel) {
            let (lock, cv) = &*gate_cb;
            let mut state = lock.lock().unwrap();
            state.0 = true;
            cv.notify_all();
            while !state.1 {
                state = cv.wait(state).unwrap();
            }
        }
    })
    .unwrap();

    let ra = tokio::spawn({
        let cached_a = cached_a.clone();
        async move { cached_a.read_ahead(0, UNIT).await }
    });
    tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || {
            let (lock, cv) = &*gate;
            let mut state = lock.lock().unwrap();
            while !state.0 {
                state = cv.wait(state).unwrap();
            }
        }
    })
    .await
    .unwrap();

    // Sibling `fork_b` joins the exact same live `CachedExtent` and starts a demand fault that
    // deterministically registers on `PartSlot::Filling` before `fork_a`'s fill resumes.
    let cached_b =
        fork_b.arenas.cached(&fork_b.local, fork_b.fetcher.clone(), extent, UNIT).await.unwrap();
    assert!(Arc::ptr_eq(&cached_a, &cached_b), "fork_b must join fork_a's live CachedExtent");
    let mut fault = Box::pin(cached_b.clone().bring_in_exact(0));
    assert!(
        futures::poll!(fault.as_mut()).is_pending(),
        "fork_b demand fault must wait on fork_a's in-flight Filling slot"
    );

    {
        let (lock, cv) = &*gate;
        let mut state = lock.lock().unwrap();
        state.1 = true;
        cv.notify_all();
    }

    assert_eq!(
        fault.await,
        Ok(true),
        "fork_b demand fault waiting on freed fork_a's fill must retry and succeed"
    );
    assert!(ra.await.unwrap() <= 1);
    assert_eq!(read(&fork_b, extent, 0, data.len()).await.unwrap(), data);

    fork_a.close().await;
    fork_b.close().await;
}
