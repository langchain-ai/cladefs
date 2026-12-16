// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's cells, by the paths that name them: those VM processes' connections have open,
//! and what the daemon does to a cell by its path, for a connection or the control API
//! ([`super::control`]), holding it meanwhile, so that no connection opens it then.
//!
//! What the control API asks for is a future (TASK-43.6): its waits, for uploads, a guest's
//! answer, and a connection's letting a cell go, hold no thread, and its cells' I/O runs on the
//! runtime's blocking threads ([`blocking`]), as do opening and closing a cell, which waits for
//! another process's lock of it, and its cell's take from object storage.
//!
//! Who holds a cell, and what is open of it, is the daemon's one table's (`crate::cell_table`,
//! TASK-160.8), each hold a value that lets the cell go as it is dropped. cladefs: a cell open is
//! one instance ([`OpenCell`]): its writer's, if a connection writes it, which the daemon's work
//! through it shares; or the one the cells a base is attached to share (backlog doc-10). No writer
//! opens a cell others have open (`EBUSY`).

use crate::Daemon;
use crate::storage::{daemon_bucket_on, part_cache, upload_closed, upload_interval_on};
use bucket_cell::cell::Kind;
use cladefs_core::cell_table::{self, CellTable};
use cladefs_core::open_cell::{Opening, release};
use cladefs_core::pages::Arena;
use cladefs_core::read_only::VersionReader;
use cladefs_core::{CellId, CellOf, Errno, ExtentInfo, OpenCell};
use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

mod capacity;
mod delete;
mod fork;
mod hold;
mod open;
mod stat;
mod wal;

pub(crate) use capacity::*;
pub(crate) use delete::*;
pub(crate) use fork::*;
pub(crate) use hold::*;
pub(crate) use open::*;
pub(crate) use stat::*;
pub(crate) use wal::*;

/// The daemon's cells, by their keys ([`cell_dir_key`]): who holds each, a writer (a VM process's
/// connection, or a cell embedded in the daemon's process) or the daemon working on it, and what
/// is open of it, the cell its writer has open or a kept cell kept open for forks.
pub(super) type Table = CellTable<dyn CellWriter, OpenCell, Kept>;

/// A cell held (`daemon.table`): by a writer, or by the daemon working on it, which no writer
/// opens meanwhile; until it is dropped.
pub(super) type Hold = cell_table::Hold<dyn CellWriter, OpenCell, Kept>;
pub(super) type AloneHold = cell_table::AloneHold<dyn CellWriter, OpenCell, Kept>;

/// cladefs: what writes a cell the daemon holds (board 13909): a VM process's connection
/// ([`crate::server::Connection`]), or a cell the daemon's own process has open, with no VM process
/// ([`crate::embedded::EmbeddedCell`]). What the daemon's work on a cell asks of its writer.
pub(super) trait CellWriter: cell_table::Writer {
    /// Its cell, once open.
    fn cell(&self) -> Option<&Arc<OpenCell>>;
    /// Sets its cell's capacity to `capacity` bytes (the control API's `ResizeCell`), as its user,
    /// a guest or the process, agrees.
    fn resize(
        &self,
        capacity: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Errno>> + Send + '_>>;
    /// It, if it is a VM process's connection.
    #[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
    fn connection(self: Arc<Self>) -> Option<Arc<crate::server::Connection>>;
}

/// cladefs: the VM process's connection writing the cell `key` names, if one does (tests).
#[cfg(test)]
pub(super) fn connection_writing(key: &Path) -> Option<Arc<crate::server::Connection>> {
    table().writer(key).and_then(CellWriter::connection)
}

/// Holds the cell `key` names on `daemon` for `connection` to write it, once a connection whose VM
/// process is gone lets it go, waiting at most [`CLOSING_WAIT`] (`EBUSY`), holding no thread
/// meanwhile: `EBUSY` while a connection not going writes it. cladefs: the cell kept open of it
/// for forks, which the hold takes, closed, once the forks of it under way are done.
#[cfg(not(madsim))]
pub(super) async fn hold_to_write(
    daemon: &Arc<Daemon>,
    key: &Path,
    connection: Weak<dyn CellWriter>,
) -> Result<Hold, Errno> {
    let (hold, kept) = hold_to_write_taking_kept(daemon, key, connection).await?;
    close_kept(daemon, kept).await;
    Ok(hold)
}

/// Like [`hold_to_write`], returning any displaced [`Kept`] cell to the caller so an embedded
/// opener can adopt a parked taken `OpenCell` in-place instead of closing and reopening it from
/// the bucket (board 16873).
pub(super) async fn hold_to_write_taking_kept(
    daemon: &Arc<Daemon>,
    key: &Path,
    connection: Weak<dyn CellWriter>,
) -> Result<(Hold, Option<Kept>), Errno> {
    daemon.table.hold_to_write(key, connection, CLOSING_WAIT).await
}

/// How long holding a cell waits for a connection whose VM process is gone to let it go: as a VM
/// restored from a snapshot at once opens the cell its VM had (TASK-39.1).
pub(super) const CLOSING_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// cladefs: how long control operations (`SyncCell`, `MakeVersion`, `DeleteCell`, `DropVersions`,
/// `ShareVersion`, `Versions`, `StatCell`, `LogicalCapacity`, `ForkCell`, `PlaceCell`,
/// `MakePublic`) wait for a going connection's close upload/checkpoint or another daemon operation
/// to release the cell (board 16200, board 16427): waiting only [`CLOSING_WAIT`] returned `EBUSY`
/// whenever a closing connection's segment upload / checkpoint PUT and head swap took more than
/// 10 s over a slow uplink, even though nobody else held the cell. Live non-going writers are
/// either used directly (where allowed) or refused `EBUSY` immediately (for exclusive ops like
/// `DeleteCell`), mounted cells fail `EBUSY` immediately, and caller disconnects still abort the
/// RPC promptly via `until_gone`.
const CLOSE_WAIT: std::time::Duration = std::time::Duration::MAX;

/// The path that names the cell at `path` in the daemon's [`table`]: whichever way a request
/// names it.
pub(super) fn cell_dir_key(path: &Path) -> PathBuf {
    local_cell::upload::blocking(|| {
        // sync host_fs: synchronous table/grant key canonicalization called from lock guards and sync APIs.
        if let Ok(path) = host_fs::canonicalize(&path) {
            return path;
        }
        // A cell not yet made: where it will be.
        // sync host_fs: synchronous table/grant key canonicalization called from lock guards and sync APIs.
        match (path.parent().map(host_fs::canonicalize), path.file_name()) {
            (Some(Ok(parent)), Some(name)) => parent.join(name),
            _ => path.to_owned(),
        }
    })
}

/// How long [`sync_unuploaded`] waits before trying a failed upload again, at first, and at most.
const UNUPLOADED_RETRY_FIRST: std::time::Duration = std::time::Duration::from_millis(100);
const UNUPLOADED_RETRY_MOST: std::time::Duration = std::time::Duration::from_secs(10);

/// Delay between retries of pending uploads and tombstone removal.
struct Backoff {
    next: std::time::Duration,
    most: std::time::Duration,
}

impl Backoff {
    fn unuploaded() -> Self {
        Self { next: UNUPLOADED_RETRY_FIRST, most: UNUPLOADED_RETRY_MOST }
    }

    async fn wait(&mut self) {
        tokio::time::sleep(self.next).await;
        self.next = (self.next * 2).min(self.most);
    }
}

/// Convenience wrappers for non-madsim unit tests operating on `Daemon::process()`.
#[cfg(all(test, not(madsim)))]
pub(super) fn table() -> &'static Table {
    &Daemon::process().table
}

#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub fn daemon_bucket() -> Result<Arc<bucket_cell::object_bucket::RoutedBucket>, Errno> {
    daemon_bucket_on(Daemon::process())
}

#[cfg(all(test, not(madsim)))]
pub(super) fn use_bucket(bucket: impl Into<Arc<bucket_cell::object_bucket::RoutedBucket>>) {
    crate::storage::use_bucket_on(Daemon::process(), bucket);
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests {
    use super::*;
    use shuttle::{future::block_on, thread};
    use std::time::Duration;

    #[test]
    fn exclusive_operations_and_fork_openers_cannot_overlap() {
        shuttle::check_random(
            || {
                let daemon = Daemon::new();
                let path = Path::new("pending-cell");
                let fork = {
                    let daemon = daemon.clone();
                    thread::spawn(move || {
                        match block_on(hold_to_fork_within(&daemon, path, Duration::ZERO)) {
                            Ok(held) => {
                                thread::yield_now();
                                assert!(daemon.table.try_hold(&cell_dir_key(path)).is_none());
                                drop(held);
                            }
                            Err(errno) => assert_eq!(errno, Errno::EBUSY),
                        }
                    })
                };
                match block_on(hold_alone_within(&daemon, path, Duration::ZERO)) {
                    Ok(held) => {
                        thread::yield_now();
                        assert!(daemon.table.try_hold(&cell_dir_key(path)).is_none());
                        drop(held);
                    }
                    Err(errno) => assert_eq!(errno, Errno::EBUSY),
                }
                fork.join().unwrap();
                // Neither a failed claim nor a completed operation may prevent the next migration.
                drop(block_on(hold_alone_within(&daemon, path, Duration::ZERO)).unwrap());
            },
            32,
        );
    }
}
