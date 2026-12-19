// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: writer inline cleanup (`docs/design/writer-inline-cleanup.md`, board 18874) in the
//! madsim world: writers deleting their own cell's dead data inline after checkpoint rounds and
//! clearing predecessor leftovers after takes, while forks, version readers, read-only opens,
//! takeovers, and collector passes run concurrently.
//!
//! Every live cell and kept version is read byte-for-byte after the run heals.

use super::{Healed, Round};
use crate::{Blocks, Profile, block_of, connect, current_daemon, guest};
use bucket_cell::layout::{self, CellId, Kind};
use bucket_cell::object_bucket::ZOMBIE_HOLD;
use cladefs::cladefsd::control::proto::{CellKind, CreateCellRequest};
use madsim::rand::Rng as _;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// Exact virtual-time upper bound for a checkpoint + inline cleanup round under BUGGIFY:
/// checkpoint create (`ZOMBIE_HOLD`) + state create (`ZOMBIE_HOLD`) + `before_list_refs` (2 s)
/// + `before_delete` (2 s) + `before_delete_batch` (5 s) + slack (matching `madsim/wal.rs`).
const CLEANUP_WITHIN: Duration = Duration::from_secs(2 * ZOMBIE_HOLD.as_secs() + 2 + 2 + 5 + 5);

/// Exact virtual-time upper bound for a clean read-only close to finish an in-flight pin refresh
/// (`BUGGIFY_HOLD` 2 s + `ZOMBIE_HOLD` 8 s) and delete its `ReaderPin` on a fault-free bucket.
const PIN_RELEASE_WITHIN: Duration = Duration::from_secs(ZOMBIE_HOLD.as_secs() + 2 + 5);

/// Exact virtual-time upper bound for a clean writer close (shutdown checkpoint + state create
/// under `ZOMBIE_HOLD`) to finish releasing its cell table hold.
const CLOSE_WITHIN: Duration = Duration::from_secs(2 * ZOMBIE_HOLD.as_secs() + 5);

async fn count_reader_pins(
    bucket: &bucket_cell::object_bucket::RoutedBucket,
    cell: CellId,
) -> usize {
    bucket_cell::bucket::list(bucket, &layout::references(cell))
        .await
        .unwrap()
        .into_iter()
        .filter(
            |m| matches!(layout::kind(&m.key), Kind::ReaderPin { parent, .. } if parent == cell),
        )
        .count()
}

/// A version reader opened during `during()` and kept alive until `healed()` so every block
/// (including dropped versions) is verified byte-for-byte on the fault-free bucket where `EIO`
/// from a deleted object is never masked by transient faults (review 1430 #6256).
struct PinnedVersion {
    host: usize,
    daemon: Weak<cladefs::cladefsd::Daemon>,
    reader: Arc<cladefs_core::read_only::VersionReader>,
    cell: CellId,
    version: u64,
    before: Blocks,
}

/// A read-only SQLite guest open kept alive across writer frees and inline cleanup until
/// `healed()`, where every pinned block is verified byte-for-byte on the fault-free bucket
/// (review 1430 #6256).
struct PinnedReadOnly {
    host: usize,
    daemon: Weak<cladefs::cladefsd::Daemon>,
    guest: cladefs::cladefsd::guest::Guest,
    cell: CellId,
    pinned: Blocks,
}

/// Open pinned handles accumulated by `workloads::cleanup::during` and verified + closed in
/// `workloads::cleanup::healed`.
#[derive(Default)]
pub(crate) struct Cleanup {
    readers: Mutex<Vec<PinnedVersion>>,
    read_only: Mutex<Vec<PinnedReadOnly>>,
}

/// Full inline-cleanup attrition profile: writers cleaning up inline while forks, version
/// readers, read-only opens, frees, large extents, takeovers, drains, and dying collectors run.
pub(crate) const INLINE_CLEANUP: Profile = Profile {
    cleanup: true,
    forks: true,
    collector_dies: true,
    frees: true,
    versions: true,
    bases: true,
    large: true,
    drains: true,
    ..Profile::PLAIN
};

/// What the inline-cleanup family runs beside a round's writer:
/// 1. A version reader on another host keeping a cut version of `round.cell` pinned across
///    frees, checkpoints, inline cleanup, version drops, and takeovers, then verified
///    byte-for-byte both mid-flight and against the fault-free bucket in [`healed`].
/// 2. On even rounds, a SQLite cell whose writer churns, frees, checkpoints, and cleans up inline
///    while a read-only open on another host holds a `ReaderPin`, kept open until [`healed`]
///    verifies every pinned block byte-for-byte against the fault-free bucket.
pub(crate) fn during(round: &Round<'_>) -> Vec<madsim::task::JoinHandle<()>> {
    let mut tasks = Vec::new();
    let count = round.nodes.len();
    let reader_host = (round.host + 1) % count;
    let handle = madsim::runtime::Handle::current();

    // Task 1: open a version reader on `round.cell` on another host, record it in `told.cleanup`
    // so it stays pinned through the heal for fault-free verification, and also probe mid-flight.
    let cell = CellId { tenant: 0, id: round.cell };
    let told = round.told.clone();
    let reader_node_id = round.nodes[reader_host].id();
    let delay = Duration::from_millis(madsim::rand::thread_rng().gen_range(50..400));
    let hold = Duration::from_millis(madsim::rand::thread_rng().gen_range(100..600));
    if let Some(node) = handle.get_node(reader_node_id) {
        tasks.push(node.spawn(async move {
            madsim::time::sleep(delay).await;
            let picked = {
                let versions = told.versions.lock().unwrap();
                if versions.is_empty() {
                    None
                } else {
                    let idx = madsim::rand::thread_rng().gen_range(0..versions.len());
                    Some(versions[idx].clone())
                }
            };
            let Some((version, before)) = picked else { return };
            let Some(daemon) = current_daemon().filter(|d| d.serving()) else { return };
            let reader = match daemon.open_version_reader(cell, version).await {
                Ok(reader) => reader,
                Err(errno) => {
                    log::info!("cleanup: version reader for {cell} v{version} refused: {errno:?}");
                    return;
                }
            };
            // Keep the reader handle alive through the heal so `healed()` verifies every block
            // without transient bucket faults masking `EIO` from a missing object.
            told.cleanup.readers.lock().unwrap().push(PinnedVersion {
                host: reader_host,
                daemon: Arc::downgrade(&daemon),
                reader: Arc::clone(&reader),
                cell,
                version,
                before: before.clone(),
            });
            // Also probe mid-flight while the writer frees/checkpoints/cleans up inline.
            madsim::time::sleep(hold).await;
            for (sequence, expected) in &before {
                let extent = cladefs::ExtentId { cell: cell.id, sequence: *sequence };
                let mut buf = vec![0u8; expected.len()];
                if let Ok(()) = reader.read_uncached(extent, 0, &mut buf).await
                    && buf != *expected
                {
                    crate::violated(
                        &told,
                        format!(
                            "cleanup: version reader of {cell} v{version} extent \
                             {sequence} read mismatched bytes"
                        ),
                    );
                    return;
                }
            }
        }));
    }

    // Task 2: on even rounds, exercise a read-only SQLite open (`ReaderPin`) alongside a writer
    // churning, freeing, checkpointing, and cleaning up inline.
    if round.round.is_multiple_of(2) && count >= 2 {
        let writer_host_idx = (round.host + 1) % count;
        let ro_host_idx = (round.host + 2) % count;
        let writer_host_num = (writer_host_idx + 1) as u8;
        let writer_node_id = round.nodes[writer_host_idx].id();
        let ro_node_id = round.nodes[ro_host_idx].id();
        let round_num = round.round;
        let told = round.told.clone();
        tasks.push(round.manager.spawn(async move {
            let made = connect(writer_host_num)
                .await
                .create_cell(CreateCellRequest {
                    capacity: 1 << 24,
                    kind: CellKind::Sqlite as i32,
                    token: Some(100 + round_num),
                    ..Default::default()
                })
                .await;
            let Ok(made) = made else { return };
            let made = made.into_inner();
            let sqlite_cell = CellId { tenant: made.tenant, id: made.cell };

            // Writer writes 3 blocks and commits Uploaded.
            let Some(writer_node) = madsim::runtime::Handle::current().get_node(writer_node_id)
            else {
                return;
            };
            let initial = writer_node
                .spawn(async move {
                    let g = guest().await;
                    if g.open_sqlite_cell(sqlite_cell).await.is_err() {
                        return None;
                    }
                    let mut pinned = Blocks::new();
                    for seq in 1..=3u64 {
                        let block = block_of(round_num + 100, seq);
                        let ext = cladefs::ExtentId { cell: sqlite_cell.id, sequence: seq };
                        if g.write(ext, 0, &block).await.is_err() {
                            return None;
                        }
                        if g.commit(cladefs::Commit::Uploaded).await.is_err() {
                            return None;
                        }
                        pinned.insert(seq, block);
                    }
                    Some((g, pinned))
                })
                .await;
            let Ok(Some((writer_guest, pinned))) = initial else { return };

            // Reader on another host opens the SQLite cell read-only (creating a `ReaderPin`)
            // and registers it in `told.cleanup.read_only` for fault-free verification in `healed`.
            let Some(ro_node) = madsim::runtime::Handle::current().get_node(ro_node_id) else {
                return;
            };
            let pinned_for_ro = pinned.clone();
            let told_for_ro = told.clone();
            let ro_opened = ro_node
                .spawn(async move {
                    let Some(daemon) = current_daemon().filter(|d| d.serving()) else {
                        return false;
                    };
                    let g = guest().await;
                    if g.open_sqlite_cell_read_only(sqlite_cell).await.is_err() {
                        return false;
                    }
                    told_for_ro.cleanup.read_only.lock().unwrap().push(PinnedReadOnly {
                        host: ro_host_idx,
                        daemon: Arc::downgrade(&daemon),
                        guest: g,
                        cell: sqlite_cell,
                        pinned: pinned_for_ro,
                    });
                    true
                })
                .await;
            if !matches!(ro_opened, Ok(true)) {
                return;
            }

            // Writer frees the pinned blocks and commits new ones so checkpoint rounds + inline
            // cleanup run while the read-only open holds its `ReaderPin`.
            let Some(writer_node) = madsim::runtime::Handle::current().get_node(writer_node_id)
            else {
                return;
            };
            let _ = writer_node
                .spawn(async move {
                    for seq in 1..=3u64 {
                        let ext = cladefs::ExtentId { cell: sqlite_cell.id, sequence: seq };
                        if writer_guest.free(ext).await.is_err() {
                            break;
                        }
                        let next_seq = seq + 10;
                        let next_ext =
                            cladefs::ExtentId { cell: sqlite_cell.id, sequence: next_seq };
                        let block = block_of(round_num + 200, next_seq);
                        if writer_guest.write(next_ext, 0, &block).await.is_err() {
                            break;
                        }
                        if writer_guest.commit(cladefs::Commit::Uploaded).await.is_err() {
                            break;
                        }
                    }
                    writer_guest.close();
                })
                .await;
        }));
    }

    tasks
}

/// Once healed (bucket fault-free, all hosts up, BEFORE `collector::healed` fences non-owner
/// hosts):
/// 1. Verify every pinned `VersionReader` opened during `during()` (including dropped versions)
///    byte-for-byte, treating ANY read error other than `ESTALE` (reader's own monotonic lease
///    expiry during a long outage) as a hard failure, then drop the handle to release its
///    `ReaderPin`.
/// 2. Verify every pinned read-only SQLite open from `during()` byte-for-byte, treating ANY read
///    error other than `ESTALE` (reader's own monotonic lease expiry) as a hard failure, then
///    close the handle to release its `ReaderPin`.
/// 3. Verify every still-named version of `healed.cell` via a fresh version reader on host 1.
pub(crate) async fn healed(healed: &Healed<'_>) -> Result<(), String> {
    let handle = madsim::runtime::Handle::current();

    // 1. Verify all open version readers from `during()` against the fault-free bucket.
    let pinned_readers = std::mem::take(&mut *healed.told.cleanup.readers.lock().unwrap());
    for pinned in pinned_readers {
        let PinnedVersion { host, daemon, reader, cell, version, before } = pinned;
        let node_id = healed.nodes[host].id();
        if crate::started_again_since(node_id, &daemon) {
            drop(reader);
            continue;
        }
        let node = handle.get_node(node_id).unwrap();
        node.spawn(async move {
            for (sequence, expected) in &before {
                let extent = cladefs::ExtentId { cell: cell.id, sequence: *sequence };
                let mut buf = vec![0u8; expected.len()];
                match reader.read_uncached(extent, 0, &mut buf).await {
                    Ok(()) if buf == *expected => {}
                    Ok(()) => {
                        return Err(format!(
                            "pinned version reader {cell} v{version} extent {sequence} mismatched"
                        ));
                    }
                    // Reader pin expired past PIN_LIVE during a long outage: expected halt.
                    Err(cladefs::Errno::ESTALE) => break,
                    Err(errno) => {
                        return Err(format!(
                            "pinned version reader {cell} v{version} extent {sequence} failed \
                             after heal: {errno:?}"
                        ));
                    }
                }
            }
            drop(reader);
            Ok::<_, String>(())
        })
        .await
        .unwrap()?;
    }

    // 2. Verify all open read-only SQLite handles from `during()` against the fault-free bucket.
    let pinned_ro = std::mem::take(&mut *healed.told.cleanup.read_only.lock().unwrap());
    for pinned in pinned_ro {
        let PinnedReadOnly { host, daemon, guest, cell, pinned: blocks } = pinned;
        let node_id = healed.nodes[host].id();
        if crate::started_again_since(node_id, &daemon) {
            guest.close();
            continue;
        }
        let node = handle.get_node(node_id).unwrap();
        let bucket = healed.bucket.clone();
        node.spawn(async move {
            let mut expired = false;
            for (seq, expected) in &blocks {
                let ext = cladefs::ExtentId { cell: cell.id, sequence: *seq };
                match guest.read(ext, 0, expected.len() as u64).await {
                    Ok(got) if got == *expected => {}
                    Ok(_) => {
                        guest.close();
                        return Err(format!(
                            "pinned read-only SQLite {cell} extent {seq} mismatched after heal"
                        ));
                    }
                    // Reader pin expired past PIN_LIVE during a long outage: expected halt.
                    Err(cladefs::Errno::ESTALE) => {
                        expired = true;
                        break;
                    }
                    Err(errno) => {
                        guest.close();
                        return Err(format!(
                            "pinned read-only SQLite {cell} extent {seq} failed after heal: \
                             {errno:?}"
                        ));
                    }
                }
            }
            let pins_before = if expired { 0 } else { count_reader_pins(&*bucket, cell).await };
            guest.close();
            // Verify clean close on a surviving host actually deletes its ReaderPin on the
            // fault-free bucket before `collector::healed` fences non-owner hosts.
            if !expired && pins_before > 0 {
                let deadline = madsim::time::Instant::now() + PIN_RELEASE_WITHIN;
                while count_reader_pins(&*bucket, cell).await >= pins_before {
                    if madsim::time::Instant::now() >= deadline {
                        return Err(format!(
                            "clean close of read-only SQLite {cell} did not release its ReaderPin \
                             within {PIN_RELEASE_WITHIN:?}"
                        ));
                    }
                    madsim::time::sleep(Duration::from_millis(50)).await;
                }
            }
            Ok::<_, String>(())
        })
        .await
        .unwrap()?;
    }

    // 3. Verify every kept version still named on `healed.cell` via a fresh version reader.
    if !healed.profile.versions {
        return Ok(());
    }
    let cell = CellId { tenant: 0, id: healed.cell };
    let versions = healed.told.versions.lock().unwrap().clone();
    if versions.is_empty() {
        return Ok(());
    }
    let owner = handle.get_node(healed.nodes[0].id()).unwrap();
    owner
        .spawn(async move {
            let daemon = current_daemon().ok_or_else(|| "host 1 has no daemon".to_owned())?;
            for (version, before) in versions {
                let reader = daemon.open_version_reader(cell, version).await.map_err(|errno| {
                    format!("healed version reader {cell} v{version}: {errno:?}")
                })?;
                for (sequence, expected) in &before {
                    let extent = cladefs::ExtentId { cell: cell.id, sequence: *sequence };
                    let mut buf = vec![0u8; expected.len()];
                    reader.read_uncached(extent, 0, &mut buf).await.map_err(|errno| {
                        format!(
                            "healed version reader {cell} v{version} extent {sequence}: {errno:?}"
                        )
                    })?;
                    if buf != *expected {
                        return Err(format!(
                            "healed version reader {cell} v{version} extent {sequence} mismatched"
                        ));
                    }
                }
            }
            Ok(())
        })
        .await
        .unwrap()
}

/// Board 18874: writers cleaning up inline while forks, version readers, read-only opens,
/// takeovers, drains, and dying collectors run concurrently. Every live cell and kept version
/// reads back byte-for-byte.
#[madsim::test]
async fn writer_inline_cleanup_keeps_live_cells_and_versions() {
    crate::survives(INLINE_CLEANUP).await;
}

/// Board 18874: with NO collector running at all, an unforked writer deletes its own dead data
/// inline after checkpoint rounds, and a taker clears its predecessor epoch's leftovers once its
/// first state counts, leaving every live extent readable byte-for-byte.
#[madsim::test]
async fn unforked_writer_cleans_up_inline_and_take_clears_leftovers() {
    let (bucket, faults) = crate::world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = crate::hosts(2, &bucket);
    let mgr = crate::manager();

    // Create a cell on host 1 (token 1).
    let cell_id = mgr
        .spawn(async {
            let made = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            made.cell
        })
        .await
        .unwrap();
    let cell = CellId { tenant: 0, id: cell_id };

    // Host 1 writes one anchor extent plus churns & frees enough extents to trigger multiple
    // periodic checkpoints and inline cleanup rounds.
    let anchor1 = block_of(1, 1);
    let anchor1_clone = anchor1.clone();
    nodes[0]
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cell).await.unwrap();
            let a1 = cladefs::ExtentId { cell: cell_id, sequence: 1 };
            g.write(a1, 0, &anchor1_clone).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            let mut prev = None;
            for seq in 2..=80u64 {
                if let Some(old) = prev.take() {
                    g.free(old).await.unwrap();
                }
                let ext = cladefs::ExtentId { cell: cell_id, sequence: seq };
                g.write(ext, 0, &block_of(1, seq)).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                prev = Some(ext);
            }
            if let Some(old) = prev {
                g.free(old).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
            }
            // Wait for at least one inline cleanup round on host 1 to delete dead objects,
            // bounded by the BUGGIFY hold envelope (`CLEANUP_WITHIN`).
            let daemon = current_daemon().unwrap();
            let deadline = madsim::time::Instant::now() + CLEANUP_WITHIN;
            while daemon.host().local().upload_metrics().cleanup_deleted_objects == 0 {
                if madsim::time::Instant::now() >= deadline {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            let stats = daemon.host().local().upload_metrics();
            assert!(
                stats.cleanup_deleted_objects > 0,
                "host 1 inline cleanup must delete dead data without a collector: {stats:?}"
            );
            // Leave an uncheckpointed free durable in the bucket before host 1 dies, so host 2's
            // `CreateCell(take)` runs a close checkpoint and must hand off epoch 2 (with epoch 1's
            // freeze leftovers) to `open_cell` rather than bumping to epoch 3 (board 18874).
            let last_ext = cladefs::ExtentId { cell: cell_id, sequence: 81 };
            g.write(last_ext, 0, &block_of(1, 81)).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            g.free(last_ext).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
        })
        .await
        .unwrap();

    // Crash host 1 so no close checkpoint or zombie state PUT runs after takeover.
    let _ = node_local::kill(nodes[0].id()).await;

    // Record epoch 1's state keys before takeover.
    let epoch1_states: Vec<String> =
        bucket_cell::testing::states(&*bucket, cell).await.into_iter().map(|m| m.key).collect();
    assert!(!epoch1_states.is_empty(), "epoch 1 must have written at least one state");

    // Host 2 takes over the cell (token 2), writes anchor 2, churns & frees so its first state
    // counts and take-leftovers + checkpoint cleanup run across the `CreateCell` -> `open_cell`
    // same-epoch handoff on host 2.
    mgr.spawn(crate::take(2, cell_id, 2)).await.unwrap();
    let anchor2 = block_of(2, 200);
    let anchor2_clone = anchor2.clone();
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cell).await.unwrap();
            let a2 = cladefs::ExtentId { cell: cell_id, sequence: 200 };
            g.write(a2, 0, &anchor2_clone).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            let mut prev = None;
            for seq in 201..=275u64 {
                if let Some(old) = prev.take() {
                    g.free(old).await.unwrap();
                }
                let ext = cladefs::ExtentId { cell: cell_id, sequence: seq };
                g.write(ext, 0, &block_of(2, seq)).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                prev = Some(ext);
            }
            if let Some(old) = prev {
                g.free(old).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
            }
            let daemon = current_daemon().unwrap();
            let deadline = madsim::time::Instant::now() + CLEANUP_WITHIN;
            while daemon.host().local().upload_metrics().cleanup_deleted_objects == 0 {
                if madsim::time::Instant::now() >= deadline {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            let stats = daemon.host().local().upload_metrics();
            assert!(
                stats.cleanup_deleted_objects > 0,
                "host 2 inline cleanup must delete predecessor leftovers & dead data: {stats:?}"
            );
            // Verify both anchors read back byte-for-byte on host 2.
            let got1 =
                g.read(cladefs::ExtentId { cell: cell_id, sequence: 1 }, 0, 4096).await.unwrap();
            assert_eq!(got1, anchor1);
            let got2 = g.read(a2, 0, 4096).await.unwrap();
            assert_eq!(got2, anchor2_clone);
            g.close();
            let close_deadline = madsim::time::Instant::now() + CLOSE_WITHIN;
            while !daemon.held().open.is_empty() {
                assert!(
                    madsim::time::Instant::now() < close_deadline,
                    "host 2 cell close did not complete within {CLOSE_WITHIN:?}"
                );
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();

    // Verify host 2 stayed in epoch 2 across `CreateCell(take)` -> `open_cell` and cleared
    // epoch 1's superseded state keys with zero collector passes.
    let head = bucket_cell::head::get(&*bucket, cell).await.unwrap().unwrap();
    assert_eq!(
        head.epoch, 2,
        "CreateCell(take) -> open_cell must hand off epoch 2 rather than bumping epoch"
    );
    let remaining_states: Vec<String> =
        bucket_cell::testing::states(&*bucket, cell).await.into_iter().map(|m| m.key).collect();
    for old_state in &epoch1_states {
        assert!(
            !remaining_states.contains(old_state),
            "predecessor state {old_state} must be cleared by take-leftovers cleanup; \
             remaining={remaining_states:?}"
        );
    }

    // Verify no non-head, non-current-epoch dead state objects remain, and that cold recovery
    // reads both anchors intact.
    let listed = bucket_cell::bucket::list(&*bucket, &cell.prefix()).await.unwrap();
    let head_epoch = head.epoch;
    let old_epoch_states: Vec<&str> = listed
        .iter()
        .filter(|m| matches!(layout::kind(&m.key), Kind::State { epoch, .. } if epoch < head_epoch))
        .map(|m| m.key.as_str())
        .collect();
    assert!(
        old_epoch_states.is_empty(),
        "no predecessor epoch state may remain after take cleanup: {old_epoch_states:?}"
    );
    let recovered = bucket_cell::recover(&*bucket, cell, head.origin()).await.unwrap();
    assert_eq!(recovered.state.extents.len(), 2);
}
