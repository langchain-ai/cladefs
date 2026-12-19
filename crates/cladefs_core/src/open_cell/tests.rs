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

/// Board 18895: `OpenCell::create_at_version` (used by `cladefs_fskit`) opens a version without
/// publishing any keeper under `<C>refs/<at>/`. Once the version is dropped, the extent freed,
/// and the parent cell checkpointed and collected, reading from the still-open version fails.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "board 18895: OpenCell::create_at_version opens a version without publishing a keeper under <C>refs/<at>/"]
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
