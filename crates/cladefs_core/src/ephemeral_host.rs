// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what a host keeps of its ephemeral cells (doc-25, TASK-698.3): its incarnation, which
//! their references name, and a journal of them, by which it retires the references of those it
//! holds no more as it starts (specs/ephemeral, `retireOnlyUnheld`).
//!
//! Its directory (`CLADEFSD_EPHEMERAL`), on the disk its ephemeral cells' cell directories are on,
//! holds:
//!
//! - `incarnation`: a random number made with the directory, new when its disk is lost: the host's
//!   ephemeral cells, their references naming it, are lost with it, and decommissioning it
//!   (`DecommissionHost`, `cladefsctl decommission-host`) retires those references. Written in
//!   base 32 wherever it is printed ([`said`]): the daemon's log, `GetStats`, cladefsctl (board
//!   8521, hotbed question 480);
//! - `cells/<TENANT>.<CELL>`, padded base 32 ([`base32_id::Padded`]), one for each ephemeral cell it may hold, written, durably, before
//!   the cell's reference: its parent and origin, its cell's path, the bucket its parent is
//!   kept in, and the cell's epoch; and the migration it is being taken by from another host, if
//!   it is (TASK-698.4), or that took it from here, the cell let go of (board 5730). Removed once
//!   the reference is;
//! - `accepted/<MIGRATION>`, padded base 32, one for each migration it accepted, so that it answers yes to a
//!   hand-over it accepted however late it is asked again, the cell gone on since
//!   (specs/ephemeral, `remembersAccepted`); kept until the migration's source, having let the
//!   cell go, asks no more and releases it (board 5734).
//!
//! Each of these files begins with a line naming its version of the family [`FORMAT`], the rest
//! JSON. The family is frozen (doc-28, board 10048): every later build reads every version of it
//! from 2 on, its corpus under `formats/ephemeral-host/`. One of a version this build doesn't
//! read, or not whole, which their durable writes never leave, is refused, failing the call
//! reading it and the daemon's start, never deleted or taken for none (board 8461): taken for
//! none it lost a migration under way, or a reference no start then retired.
//!
//! As the daemon starts, before it serves, each journal entry whose cell is not there, an
//! ephemeral cell's of its cell, has its reference retired and goes: a fork its host crashed in,
//! or a deletion; and each a migration was taking here and never accepted, what it took dropped
//! with it. First, its incarnation's tombstone is looked for in the bucket of each entry's
//! reference: found, the host was decommissioned, its cells' references retired, what they read
//! perhaps collected, and the daemon refuses to start (board 8519) until its operator moves the
//! directory aside, its cells with it, for a new incarnation; as each ephemeral fork of it is
//! refused (`bucket_cell::lifecycle::refer_ephemeral`, `ESTALE`).

use crate::CellId;
use anyhow::{Context as _, Error, bail};
use bucket_cell::layout::Origin;
use host_fs::aio;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The host's ephemeral cells' directory (see the module's docs).
pub struct Host {
    dir: PathBuf,
    incarnation: u64,
    host: std::sync::Weak<crate::Host>,
    local: Arc<local_cell::Host>,
    host_cells: Arc<crate::host_cell::State>,
    /// Temp filenames currently being staged by concurrent `write_durably` calls, so live
    /// `entries()` and `accepted_cells()` scans skip them rather than unlinking in-flight staged
    /// files (board 11556).
    staging: Mutex<std::collections::HashSet<std::ffi::OsString>>,
    /// Temp file paths abandoned by abruptly cancelled `write_durably` calls (recorded in `Drop`
    /// without synchronous disk I/O and unlinked asynchronously by the next `write_durably`,
    /// review #950 #5468).
    abandoned: Mutex<Vec<PathBuf>>,
    /// Number of full `verify_held` invocations on this host, for unit tests verifying retry
    /// deduplication (review 402 #2456).
    #[cfg(any(test, feature = "testing"))]
    verify_calls: std::sync::atomic::AtomicU64,
}

/// Proof that an accepted cell's staged promotion belongs to this host and
/// the journal records it as taken. Only the transfer can issue this proof.
pub struct PromotionTransferred(Entry);

impl PromotionTransferred {
    pub fn into_entry(self) -> Entry {
        self.0
    }
}

/// Per-host state holding the opened ephemeral cells' directory (board 10962).
pub struct State(Mutex<Option<Arc<Host>>>);

impl State {
    pub fn new() -> Self {
        Self(Mutex::new(None))
    }
}

/// The family of the files of the host's ephemeral cells' directory (doc-28, board 10048), whose
/// first line is [`HEADER`] and the version. A change to what they hold, [`Entry`] and
/// [`Migrating`] among it, is a new version, whose reader still reads every one before.
/// 1: board 8461, its names in hexadecimal. 2: its names in padded base 32
/// ([`base32_id::Padded`]), as every other ID is written; frozen, nothing reads 1's.
pub const FORMAT: formats::Format = formats::Format::new("ephemeral host", 2, 2);

/// What each file's first line says before its version.
const HEADER: &str = "cladefs ephemeral host ";

/// The error of a file of the host's ephemeral cells' directory whose first line names no
/// version of [`FORMAT`]: refused (a version named, but not read, is [`formats::Refused`]).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a file of no ephemeral host format, its first line {found:?}: refused")]
pub struct Format {
    /// Its first line, its first 64 characters.
    pub found: String,
}

/// A journal entry: an ephemeral cell the host may hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub child: CellId,
    pub origin: Origin,
    pub path: PathBuf,
    pub bucket: String,
    /// The cell's epoch: its last migration's, each newer than every one before it, as the
    /// prepares of the hosts it was on carry it, so that a target tells a late prepare from the
    /// cell's next (board 5732). 0 for a cell forked here, never migrated.
    pub epoch: u64,
    /// The migration it is being taken by, or that took it from here, if any.
    pub migrating: Option<Migrating>,
}

/// A migration of a journal entry's cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Migrating {
    /// Being taken here by migration `id`, its files staged beside its path ([`staging`]), until
    /// this host accepts it; `token` made as this host took its prepare, new to that take, which
    /// its hand-over must name (specs/ephemeral, `boundToPrepare`).
    Receiving { id: u64, token: u64 },
    /// Handed over by migration `id` to the peer at `peer`, which accepted it: its cell directory
    /// goes, then its reference, then this entry, `peer` told it may forget it accepted `id`
    /// (board 5730, board 5734).
    HandedOver { id: u64, peer: String },
}

impl Entry {
    /// The migration taking its cell here, if one is: its ID and token.
    pub fn receiving(&self) -> Option<(u64, u64)> {
        match self.migrating {
            Some(Migrating::Receiving { id, token }) => Some((id, token)),
            _ => None,
        }
    }
}

/// Where a migration `migration` to `path` stages the cell's files until its hand-over.
pub fn staging(path: &Path, migration: u64) -> PathBuf {
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    path.with_file_name(format!(".{name}.migrating-{migration:x}"))
}

/// Recognize only the canonical spelling emitted by staging, including the
/// migration ID. The caller checks the target name against its placement rules.
pub fn staged_target(name: &str) -> Option<&str> {
    let (target, id) = name.strip_prefix('.')?.rsplit_once(".migrating-")?;
    // An invalid ID means this name is not migration staging. Leave it untouched.
    let migration = u64::from_str_radix(id, 16).ok()?;
    if target.is_empty() || target.starts_with('.') || target.contains('/') {
        return None;
    }
    (staging(Path::new(target), migration) == Path::new(name)).then_some(target)
}

/// A migration retry found the cell directory gone. Its last rmdir may have
/// succeeded without a durable parent sync, so finish that before forgetting
/// the journal entry. A missing parent has no directory entry to sync.
pub async fn sync_removed_parent(path: &Path) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    match aio::sync_dir(parent).await {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Opens the host's ephemeral cells' directory at `dir` on `host_ctx`, made if it is not there
/// with a new incarnation, as `host_ctx`'s from now on.
pub async fn open_on(host_ctx: &crate::Host, dir: &Path) -> Result<Arc<Host>, Error> {
    for made in [CELLS, ACCEPTED] {
        let made = dir.join(made);
        aio::create_dir_all_durably(&made)
            .await
            .with_context(|| format!("making {}", made.display()))?;
    }
    let path = dir.join(INCARNATION);
    let incarnation = match read_bounded(&path, MAX_FIXED_RECORD_BYTES).await? {
        Some(incarnation) => incarnation,
        None => {
            let incarnation = node_local::sim_random_u64().unwrap_or_else(rand::random) | 1;
            write_durably(&path, &encode_bounded(&incarnation, MAX_FIXED_RECORD_BYTES)?).await?;
            incarnation
        }
    };
    // Reap any stale `incarnation` staging files (`incarnation.new` or
    // `incarnation.new.<16 hex>`) left in the host root by a cancelled or crashed `open_on`,
    // without touching unrelated neighboring files (review #954 #5477, review #957 #5481).
    let mut root_dir = aio::read_dir(dir).await?;
    while let Some(found) = root_dir.next_entry().await? {
        let entry_path = found.path();
        if is_staged_incarnation(&entry_path)
            && let Err(err) = aio::remove_file(&entry_path).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
    }
    let host = Arc::new(Host {
        dir: dir.to_owned(),
        incarnation,
        host: host_ctx.weak(),
        local: host_ctx.local().clone(),
        host_cells: host_ctx.host_cells().clone(),
        staging: Mutex::new(std::collections::HashSet::new()),
        abandoned: Mutex::new(Vec::new()),
        #[cfg(any(test, feature = "testing"))]
        verify_calls: std::sync::atomic::AtomicU64::new(0),
    });
    *host_ctx.ephemeral.0.lock().unwrap() = Some(host.clone());
    log::info!("{}", opened(dir, incarnation));
    Ok(host)
}

/// Opens the host's ephemeral cells' directory at `dir`, made if it is not there with a new
/// incarnation, as this process's from now on.
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub async fn open(dir: &Path) -> Result<Arc<Host>, Error> {
    open_on(crate::Host::process(), dir).await
}

/// What the daemon logs as it opens the host's ephemeral cells' directory at `dir`, of
/// incarnation `incarnation`: its last word the incarnation, as an operator gives it to
/// `cladefsctl decommission-host` ([`said`]).
pub fn opened(dir: &Path, incarnation: u64) -> String {
    format!("cladefsd: ephemeral cells at {}, incarnation {}", dir.display(), said(incarnation))
}

/// An incarnation as everything prints it, and an operator types it (board 8521, hotbed question
/// 480): in base 32, as cells' and tenants' IDs are ([`base32_id::Short`]).
pub fn said(incarnation: u64) -> base32_id::Short {
    base32_id::Short(incarnation)
}

/// `host_ctx`'s ephemeral cells' directory, if the daemon opened one: `ENOTSUP` else, as a host
/// without one keeps no ephemeral cell.
pub fn host_on(host_ctx: &crate::Host) -> Result<Arc<Host>, crate::Errno> {
    host_ctx.ephemeral.0.lock().unwrap().clone().ok_or(crate::Errno::ENOTSUP)
}

const CELLS: &str = "cells";
const ACCEPTED: &str = "accepted";
/// Exclusive ownership of the daemon's reader incarnation. It is separate
/// from the incarnation used by durable ephemeral cells, which survive restart.
pub struct Readers {
    pub incarnation: u64,
    path: Option<PathBuf>,
    primary: Option<u64>,
    _lock: Option<aio::Flock>,
}

impl Host {
    pub fn readers_dir(&self) -> PathBuf {
        self.dir.join("readers")
    }
}

impl Readers {
    pub async fn open(
        dir: Option<PathBuf>,
        bucket: &bucket_cell::object_bucket::RoutedBucket,
        primary: Option<u64>,
    ) -> Result<Self, Error> {
        let mut readers = Self::locked(dir, primary).await?;
        readers.replace(bucket).await?;
        Ok(readers)
    }

    async fn locked(dir: Option<PathBuf>, primary: Option<u64>) -> Result<Self, Error> {
        let (path, lock, old) = if let Some(dir) = dir {
            aio::create_dir_all_durably(&dir).await?;
            let lock = aio::Flock::try_lock(aio::File::open(&dir).await?).await?;
            let path = dir.join(INCARNATION);
            let old = read_bounded::<u64>(&path, MAX_FIXED_RECORD_BYTES).await?;
            if old.is_some_and(|v| v % 2 == 0 || Some(v) == primary) {
                bail!("invalid previous reader incarnation in {}", path.display());
            }
            (Some(path), Some(lock), old)
        } else {
            // With no persistent identity a lost host needs operator retirement.
            (None, None, None)
        };
        Ok(Self { incarnation: old.unwrap_or(0), path, primary, _lock: lock })
    }

    /// Retire a journal on a disk used by a previous boot. It can safely
    /// reappear after a crash during unlink, since retirement is idempotent.
    pub async fn retire_at(
        dir: &Path,
        bucket: &bucket_cell::object_bucket::RoutedBucket,
        primary: Option<u64>,
    ) -> Result<(), Error> {
        let old = Self::locked(Some(dir.to_owned()), primary).await?;
        if old.incarnation != 0 {
            old.retire(bucket).await?;
            aio::remove_file(dir.join(INCARNATION)).await?;
            aio::sync_dir(dir).await?;
        }
        Ok(())
    }

    async fn retire(&self, bucket: &bucket_cell::object_bucket::RoutedBucket) -> Result<(), Error> {
        let old = self.incarnation;
        if old != 0 {
            let buckets = bucket.ephemeral_buckets().await?;
            loop {
                let done = bucket_cell::lifecycle::decommission(bucket, &buckets, old, 256).await?;
                if done.left == 0 {
                    break;
                }
                if done.retired == 0 {
                    bail!("reader retirement made no progress");
                }
            }
        }
        Ok(())
    }

    /// Exclusive ownership is required, including all outstanding publications
    /// and releases. Keep the directory locked while replacing the durable ID.
    pub async fn replace(
        &mut self,
        bucket: &bucket_cell::object_bucket::RoutedBucket,
    ) -> Result<(), Error> {
        self.retire(bucket).await?;
        let old = self.incarnation;
        let next = loop {
            let id = node_local::sim_random_u64().unwrap_or_else(rand::random) | 1;
            if Some(id) != self.primary && id != old {
                break id;
            }
        };
        if let Some(path) = &self.path {
            write_durably(path, &encode_bounded(&next, MAX_FIXED_RECORD_BYTES)?).await?;
        }
        self.incarnation = next;
        Ok(())
    }
}

const INCARNATION: &str = "incarnation";

impl Host {
    /// Its incarnation, which its ephemeral cells' references name.
    pub fn incarnation(&self) -> u64 {
        self.incarnation
    }

    fn entry_path(&self, child: CellId) -> PathBuf {
        let (tenant, id) = (base32_id::Padded(child.tenant), base32_id::Padded(child.id));
        self.dir.join(CELLS).join(format!("{tenant}.{id}"))
    }

    fn accepted_path(&self, migration: u64) -> PathBuf {
        self.dir.join(ACCEPTED).join(base32_id::Padded(migration).to_string())
    }

    /// Notes, durably, that it may hold `entry`'s ephemeral cell: before its reference is written.
    pub async fn note(&self, entry: &Entry) -> Result<(), Error> {
        self.write_durably(
            &self.entry_path(entry.child),
            &encode_bounded(entry, MAX_ENTRY_RECORD_BYTES)?,
        )
        .await
    }

    /// Finish a verified acceptance, including at boot (board 17160). Keep
    /// Receiving durable until transfer succeeds. Otherwise a bucket failure
    /// followed by a crash would leave nothing for recovery to retry.
    pub async fn take_accepted(&self, mut entry: Entry) -> Result<PromotionTransferred, Error> {
        let host = self.host.upgrade().context("ephemeral host context dropped")?;
        let bucket = crate::host_cell::bucket_loaded_on(&host, &entry.bucket).await?;
        fail::fail_point!("ephemeral_host::transfer_promotion", |_| {
            Err(anyhow::anyhow!("transferring promotion: injected bucket failure"))
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            bucket_cell::lifecycle::transfer_promotion(&*bucket, entry.child, self.incarnation),
        )
        .await
        .context("transferring staged promotion timed out")??;
        entry.migrating = None;
        self.note(&entry).await?;
        Ok(PromotionTransferred(entry))
    }

    /// Forgets `child`, its reference gone: durably, so that no crash brings its entry back
    /// (TASK-714). Failing, it says so (board 5721: an entry left, said nowhere, had this host
    /// refuse every later migration of the cell to it, the cell "here"), for its caller to try
    /// again: forgetting an entry gone already syncs its directory still, finishing a removal whose
    /// sync failed.
    pub async fn forget(&self, child: CellId) -> Result<(), Error> {
        let path = self.entry_path(child);
        match aio::remove_file(&path).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).with_context(|| format!("forgetting {}", path.display())),
        }
        aio::sync_dir(self.dir.join(CELLS))
            .await
            .with_context(|| format!("forgetting {}", path.display()))
    }

    /// Remembers, durably, that it accepted migration `migration`, of the cell `child`, until its
    /// source releases it.
    pub async fn accept(&self, migration: u64, child: CellId) -> Result<(), Error> {
        self.write_durably(
            &self.accepted_path(migration),
            &encode_bounded(&child, MAX_FIXED_RECORD_BYTES)?,
        )
        .await
    }

    /// The cell migration `migration` took, if this host accepted it. Failing if its acceptance is
    /// there but unread, its disk failing, not whole, which its durable write never leaves, or of
    /// another format: taken for none, the cell would go unnoted as taken, and a crash lose it
    /// (boards 6908, 8461).
    pub async fn accepted_cell(&self, migration: u64) -> Result<Option<CellId>, Error> {
        read_bounded(&self.accepted_path(migration), MAX_FIXED_RECORD_BYTES).await
    }

    /// Whether it accepted migration `migration`: a `stat` that fails, its error, never taken for
    /// no acceptance, which would refuse or drop a cell it accepted (board 14722).
    pub async fn accepted(&self, migration: u64) -> Result<bool, Error> {
        Ok(aio::exists(self.accepted_path(migration)).await?)
    }

    /// Syncs `accepted/` durably so a retried release observing an already-unlinked acceptance
    /// finishes making that removal durable without unlinking any racing acceptance (review #954
    /// #5476).
    pub async fn sync_accepted(&self) -> Result<(), Error> {
        aio::sync_dir(self.dir.join(ACCEPTED)).await?;
        Ok(())
    }

    /// Forgets, durably, that it accepted migration `migration`: its source let the cell go, and
    /// asks no more (board 5734). As with [`Self::forget`], releasing an acceptance already gone
    /// still syncs `accepted/` so retrying after a failed or cancelled directory sync finishes
    /// making the removal durable (review #950 #5471).
    pub async fn release(&self, migration: u64) -> Result<(), Error> {
        match aio::remove_file(self.accepted_path(migration)).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        self.sync_accepted().await
    }

    /// The entry of the cell migration `migration` is taking here, if one is.
    pub async fn receiving(&self, migration: u64) -> Result<Option<Entry>, Error> {
        let taking = |entry: &Entry| entry.receiving().is_some_and(|(id, _)| id == migration);
        Ok(self.entries().await?.into_iter().find(taking))
    }

    /// The entries of the cells handed over from `path`, not yet let go of.
    pub async fn handed_over(&self, path: &Path) -> Result<Vec<Entry>, Error> {
        let handed = |entry: &Entry| {
            matches!(entry.migrating, Some(Migrating::HandedOver { .. })) && entry.path == path
        };
        Ok(self.entries().await?.into_iter().filter(handed).collect())
    }

    /// The ephemeral cell `child`'s entry, if it has one.
    /// cladefs: failing if it is unread, its disk failing (board 5748), not whole or of another
    /// format (board 8461), or naming a different child than its filename (board 5536), rather
    /// than as none, which a migration's prepare would write over.
    pub async fn entry(&self, child: CellId) -> Result<Option<Entry>, Error> {
        let path = self.entry_path(child);
        let Some(entry) = read::<Entry>(&path).await? else {
            return Ok(None);
        };
        if entry.child != child {
            bail!(
                "ephemeral journal note {} names child {}, expected {child}",
                path.display(),
                entry.child
            );
        }
        Ok(Some(entry))
    }

    /// Unlinks a staged temp file if it is not currently in flight in `self.staging`.
    async fn reap_stale_staged(&self, path: &Path) -> Result<(), Error> {
        let in_flight =
            path.file_name().is_some_and(|name| self.staging.lock().unwrap().contains(name));
        if !in_flight
            && let Err(err) = aio::remove_file(path).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
        Ok(())
    }

    /// Best-effort async unlink of any staged temp files abandoned by abruptly cancelled
    /// `write_durably` calls (review #950 #5468).
    async fn drain_abandoned(&self) {
        let paths = std::mem::take(&mut *self.abandoned.lock().unwrap());
        for staged in paths {
            // Best-effort cleanup of an uncommitted temp file from a cancelled write;
            // `entries()` / `accepted_cells()` also reap any leftovers on scan or restart.
            let _ = aio::remove_file(&staged).await;
        }
    }

    /// Its journal's entries. A note staged (`.new`), which a crash in [`write_durably`] may
    /// leave, goes; one there but unread, not whole, of another format, or whose filename does not
    /// match its decoded `child` fails it, removed never (boards 5536, 5748, 8461): removed, its
    /// cell's entry went, the cell noted on no host, its reference never retired.
    pub async fn entries(&self) -> Result<Vec<Entry>, Error> {
        let mut entries = Vec::new();
        let mut dir = aio::read_dir(self.dir.join(CELLS)).await?;
        while let Some(found) = dir.next_entry().await? {
            let path = found.path();
            if is_staged(&path) {
                self.reap_stale_staged(&path).await?;
                continue;
            }
            // Listed, then gone: forgotten meanwhile, no entry.
            if let Some(entry) = read::<Entry>(&path).await? {
                let expected = self.entry_path(entry.child);
                if path.file_name() != expected.file_name() {
                    bail!(
                        "ephemeral journal note {} names child {}, expected filename {}",
                        path.display(),
                        entry.child,
                        expected.display()
                    );
                }
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Snapshot the staging paths still owned after boot reconciliation, before
    /// accepting any new migration. A failed forget may have unlinked the note
    /// without syncing the directory. Make that absence durable before reaping
    /// anything a crash could otherwise restore a Receiving note for (board 18093).
    pub async fn receiving_staging(&self) -> Result<std::collections::BTreeSet<PathBuf>, Error> {
        aio::sync_dir(self.dir.join(CELLS)).await?;
        Ok(self
            .entries()
            .await?
            .into_iter()
            .filter_map(|entry| entry.receiving().map(|(id, _)| staging(&entry.path, id)))
            .collect())
    }

    /// Writes `bytes` to a file at `path`, whole, durably, over any there, using a unique sibling
    /// temp name registered in `self.staging` so concurrent writers for the same tenant (or live
    /// `entries()`/`accepted_cells()` scans) never collide on or unlink each other's temp file
    /// (board 11556). If this future is dropped mid-write, `Drop` queues the temp path in
    /// `self.abandoned` without synchronous disk I/O so the next `write_durably` unlinks it
    /// asynchronously (review #950 #5468).
    async fn write_durably(&self, path: &Path, bytes: &[u8]) -> Result<(), Error> {
        const MAX_ABANDONED_STAGING: usize = 256;
        struct StagingGuard<'a> {
            staging: &'a Mutex<std::collections::HashSet<std::ffi::OsString>>,
            abandoned: &'a Mutex<Vec<PathBuf>>,
            name: std::ffi::OsString,
            staged: Option<PathBuf>,
        }
        impl Drop for StagingGuard<'_> {
            fn drop(&mut self) {
                self.staging.lock().unwrap().remove(&self.name);
                if let Some(staged) = self.staged.take() {
                    let mut abandoned = self.abandoned.lock().unwrap();
                    if abandoned.len() < MAX_ABANDONED_STAGING {
                        abandoned.push(staged);
                    }
                }
            }
        }
        self.drain_abandoned().await;
        let staged = staged_path(path)?;
        let name = staged
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("{} has no filename", staged.display()))?
            .to_os_string();
        self.staging.lock().unwrap().insert(name.clone());
        let mut guard = StagingGuard {
            staging: &self.staging,
            abandoned: &self.abandoned,
            name,
            staged: Some(staged.clone()),
        };
        let res = write_staged_durably(&staged, path, bytes).await;
        if res.is_err() {
            // Best-effort cleanup of an uncommitted temp file on error (stale files after abrupt
            // cancellation are also drained by `drain_abandoned()` and reaped by directory scans).
            let _ = aio::remove_file(&staged).await;
        }
        // Either committed or explicitly unlinked above; no need for `Drop` to queue it.
        guard.staged = None;
        res
    }

    /// Returns whether any non-staged acceptance record under `accepted/` currently names `child`
    /// (review 394 #2393).
    pub async fn has_accepted_for(&self, child: CellId) -> Result<bool, Error> {
        Ok(self.accepted_cells().await?.contains(&child))
    }

    /// Returns the set of cell IDs currently named by non-staged acceptance records under
    /// `accepted/`. Unreadable, oversized, non-regular, or corrupt acceptance records fail cleanly
    /// (board 8461, review 394 #2398). Stale staged temp files left by crashes or cancelled
    /// `accept()` calls are reaped incrementally while streaming directory entries (review #950
    /// #5468, #5469).
    async fn accepted_cells(&self) -> Result<std::collections::HashSet<CellId>, Error> {
        let mut cells = std::collections::HashSet::new();
        let mut dir = aio::read_dir(self.dir.join(ACCEPTED)).await?;
        while let Some(found) = dir.next_entry().await? {
            let path = found.path();
            if is_staged(&path) {
                self.reap_stale_staged(&path).await?;
                continue;
            }
            if let Some(child) = read_bounded::<CellId>(&path, MAX_FIXED_RECORD_BYTES).await? {
                cells.insert(child);
            }
        }
        Ok(cells)
    }

    /// Retires the references of the ephemeral cells its journal names that it holds no more: its
    /// cell at its path gone, or not an ephemeral cell's of its cell; or a migration's it was
    /// taking, never accepted, which the daemon's going stopped. Those handed over it leaves to
    /// the migration's letting go (`cladefsd::migration`), which runs first. Returns how many. An entry
    /// whose retiring fails, its disk failing, is said and left: to the next start, or to a
    /// migration's prepare here, which takes an entry of a cell this host holds not for none
    /// (board 5721); the daemon starts whatever one entry's disk does.
    /// cladefs: fails first if the host's incarnation was decommissioned, as the bucket of any
    /// entry's reference says ([`Host::refuse_decommissioned`], board 8519).
    pub async fn retire_stale(&self) -> Result<usize, Error> {
        let entries = self.entries().await?;
        let accepted_cells = self.accepted_cells().await?;
        self.refuse_decommissioned(&entries).await?;
        let mut retired = 0;
        for entry in entries {
            let child = entry.child;
            match self.retire_if_stale(entry, &accepted_cells).await {
                Ok(gone) => retired += usize::from(gone),
                Err(err) => log::warn!("cladefsd: retiring {child}, held no more: {err:#}"),
            }
        }
        Ok(retired)
    }

    /// Fails if its incarnation was decommissioned, as the tombstone in the bucket of any of
    /// `entries`' references says (board 8519): its cells' references retired, what they read
    /// may be collected, and its reads of it fail or find it gone; going on, it would serve them
    /// on as if whole. Its bucket failing to say fails it too: not knowing is no answer (AGENTS.md,
    /// No silent fallbacks). One request a bucket.
    async fn refuse_decommissioned(&self, entries: &[Entry]) -> Result<(), Error> {
        let mut asked = std::collections::BTreeSet::new();
        for entry in entries {
            let parent = entry.origin.parent;
            if !asked.insert((entry.bucket.as_str(), bucket_cell::layout::ephemeral_bucket(parent)))
            {
                continue;
            }
            let bucket = crate::host_cell::bucket_in(&self.host_cells, &entry.bucket)?;
            let found =
                bucket_cell::lifecycle::decommissioned(&*bucket, self.incarnation, parent).await;
            if found.map_err(bucket_cell::Error::from)? {
                bail!(
                    "incarnation {} of {} was decommissioned (DecommissionHost): its ephemeral \
                     cells' references are retired, and what they read may be collected; move \
                     the directory aside, its cells with it, for the daemon to start of a new \
                     incarnation",
                    said(self.incarnation),
                    self.dir.display()
                );
            }
        }
        Ok(())
    }

    /// [`Host::retire_stale`]'s of `entry`: whether it retired it.
    async fn retire_if_stale(
        &self,
        entry: Entry,
        accepted_cells: &std::collections::HashSet<CellId>,
    ) -> Result<bool, Error> {
        if let Some(Migrating::HandedOver { .. }) = entry.migrating {
            return Ok(false);
        }
        // A migration it accepted, crashed before it noted the cell taken: taken, as the
        // hand-over did (TASK-713); the cell its, as its source let it go.
        let accepted = match entry.receiving() {
            Some((migration, _)) => self.accepted(migration).await?,
            None => false,
        };
        if accepted {
            let reason = self.verify_held(&entry).await?;
            if reason.is_none() {
                self.take_accepted(entry).await?;
                return Ok(false);
            }
            // Only retire an accepted `Receiving` entry if the cell on disk was genuinely
            // promoted to bucket-backed for `entry.child`. If `store`, `local-checkpoint`, a live
            // segment, or the cell directory is missing/unmade/mismatched, keep the `Receiving`
            // journal entry intact so a retried `MigrateHandOver` sees `Some(Receiving)` and
            // defers with `UNAVAILABLE` instead of seeing `None` and falsely acknowledging `true`
            // to the source (board 15554, review 394 #2391).
            let promoted = host_fs::blocking_async(|| {
                Ok::<_, Error>(
                    local_cell::host_ephemeral(&entry.path).is_ok_and(|eph| !eph)
                        && local_cell::host_cell(&entry.path).is_ok_and(|id| id == entry.child),
                )
            })
            .await?;
            if promoted {
                self.retire(&entry).await?;
                return Ok(true);
            }
            log::warn!(
                "cladefsd: accepted migration for {} at {} is not validly held on disk ({}); \
                 keeping Receiving journal entry so retries defer instead of acknowledging",
                entry.child,
                entry.path.display(),
                reason.as_deref().unwrap_or("unknown")
            );
            return Ok(false);
        }
        // A migration being taken, which the daemon's going stopped: given up (TASK-698.4).
        if let Some((migration, _)) = entry.receiving() {
            self.drop_moved(&entry).await?;
            // Its entry and reference, then its files: dropped part way, a staging an entry names
            // is one a retry of its migration may take for whole (board 5721).
            self.retire(&entry).await?;
            let staged = staging(&entry.path, migration);
            let dropped = match aio::exists(&staged).await {
                Ok(false) => Ok(()),
                Ok(true) => {
                    host_fs::blocking_async(|| local_cell::remove_dir_all_on(&self.local, &staged))
                        .await
                }
                Err(err) => Err(err),
            };
            if let Err(err) = dropped {
                log::warn!("cladefsd: dropping {}, given up: {err}", staged.display());
            }
            return Ok(true);
        } else if self.holds(&entry).await? {
            return Ok(false);
        }
        // If `entry.path` was committed to deletion (`store.deleted`), ensure the rename is synced
        // before retiring the bucket reference, and unlink `local-checkpoint` before forgetting
        // the journal entry so retries never confuse pending and finished retirement (review 339
        // #2020/#2021).
        let deleting = host_fs::blocking_async(|| local_cell::deleting_host(&entry.path)).await?;
        if !deleting && accepted_cells.contains(&entry.child) {
            let promoted = host_fs::blocking_async(|| {
                Ok::<_, Error>(
                    local_cell::host_ephemeral(&entry.path).is_ok_and(|eph| !eph)
                        && local_cell::host_cell(&entry.path).is_ok_and(|id| id == entry.child),
                )
            })
            .await?;
            if !promoted {
                log::warn!(
                    "cladefsd: accepted cell {} at {} is not held on disk while acceptance record \
                     remains; keeping journal entry so retries defer instead of acknowledging",
                    entry.child,
                    entry.path.display()
                );
                return Ok(false);
            }
        }
        if deleting {
            aio::sync_dir(&entry.path).await?;
            self.retire_reference(&entry).await?;
            host_fs::blocking_async(|| local_cell::remove_local_checkpoint_host(&entry.path))
                .await?;
            self.forget(entry.child).await?;
        } else {
            self.retire(&entry).await?;
        }
        Ok(true)
    }

    /// Retires `entry`'s reference, then the entry: retiring it again, after either failed,
    /// finishes it.
    pub async fn retire(&self, entry: &Entry) -> Result<(), Error> {
        self.retire_reference(entry).await?;
        self.forget(entry.child).await
    }

    /// Retires the bucket reference, leaving the caller to forget the journal entry.
    pub async fn retire_reference(&self, entry: &Entry) -> Result<(), Error> {
        let ambiguous = std::sync::atomic::AtomicBool::new(false);
        self.retire_reference_tracked(entry, &ambiguous).await
    }

    /// Retires the bucket reference while recording in `ambiguous` whether any remote `DELETE`
    /// attempt failed/retried, letting callers distinguish ambiguous remote DELETEs from local
    /// journal cleanup failures (review 477 #3011, #3017).
    pub async fn retire_reference_tracked(
        &self,
        entry: &Entry,
        ambiguous: &std::sync::atomic::AtomicBool,
    ) -> Result<(), Error> {
        let bucket = crate::host_cell::bucket_in(&self.host_cells, &entry.bucket)?;
        let (origin, child) = (entry.origin, entry.child);
        let unreferred = bucket_cell::lifecycle::unrefer_ephemeral_tracked(
            &*bucket,
            origin,
            self.incarnation,
            child,
            ambiguous,
        );
        unreferred.await.map_err(bucket_cell::Error::from)?;
        Ok(())
    }

    /// Removes the cell directory at the path of `entry`, a migration's being taken here, if it is
    /// its cell's: taken into place already, its acceptance not (boards 5721, 5728). Its source,
    /// letting the cell go only once it is accepted, holds it still; left, a retry took it after
    /// its reference was retired, and it kept the path from every later migration to it. Its
    /// removal may have stopped after renaming the description (board 18035).
    pub async fn drop_moved(&self, entry: &Entry) -> Result<(), Error> {
        if !aio::exists(&entry.path).await? {
            sync_removed_parent(&entry.path).await?;
            return Ok(());
        }
        if held_at(&self.local, entry).await? {
            log::warn!(
                "cladefsd: {}: a migration's cell, never accepted, removed",
                entry.path.display()
            );
            let path = entry.path.clone();
            let local = self.local.clone();
            return host_fs::blocking_async(move || local_cell::remove_cell_dir_on(&local, &path))
                .await;
        }
        // A retry cannot use holds alone: store.deleted makes the directory look
        // unmade. Keep the journal until cleanup finishes. Never remove a live
        // replacement, a different cell's tombstone, or a pending bucket deletion.
        if aio::exists(entry.path.join(local_cell::DESCRIPTION)).await? {
            return Ok(());
        }
        let outcome = host_fs::blocking_async(|| {
            use local_cell::{DeletedKind, EmptyDirRemoval, ExpectedTombstone, TombstonedDir};
            let Some(dir) = TombstonedDir::lock_on(&self.local, &entry.path)? else {
                return Ok(EmptyDirRemoval::Gone);
            };
            match dir.deleted_kind()? {
                DeletedKind::Ephemeral(cell, Some(bucket))
                    if cell == entry.child
                        && bucket == entry.bucket
                        && dir.delete_bucket_intent()?.is_none() =>
                {
                    dir.remove(&self.local, ExpectedTombstone::Any)?;
                    Ok(EmptyDirRemoval::Removed)
                }
                DeletedKind::None => {
                    // The last unlink succeeded but rmdir failed. Recheck under lock.
                    drop(dir);
                    local_cell::remove_empty_cell_dir_on(&self.local, &entry.path)
                }
                _ => Ok(EmptyDirRemoval::NotEmpty),
            }
        })
        .await?;
        if matches!(outcome, local_cell::EmptyDirRemoval::Gone) {
            sync_removed_parent(&entry.path).await?;
        }
        Ok(())
    }

    /// Whether it holds `entry`'s cell: its cell directory there, whole, its ephemeral cell's.
    /// Failing to read it says neither (board 5721): an entry retired as a reading of its cell
    /// failed, its disk failing, left a cell this host held with no entry and no reference.
    pub async fn holds(&self, entry: &Entry) -> Result<bool, Error> {
        held(&self.local, entry).await.with_context(|| format!("reading {}", entry.path.display()))
    }

    /// Number of full `verify_held` invocations on this host (tests only, review 402 #2456).
    #[cfg(any(test, feature = "testing"))]
    pub fn verify_calls(&self) -> u64 {
        self.verify_calls.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Verifies that `entry.path` holds `entry`'s complete, intact, key-authenticated ephemeral
    /// cell (description, bucket, cell ID, authenticated local-checkpoint, parent origin, and
    /// every live segment referenced by the checkpoint; board 15554, review 394 #2391, review 402
    /// #2451-#2453, #2459). Retries once on a validation mismatch to tolerate a concurrent live
    /// writer atomically publishing a newer checkpoint and unlinking a superseded segment. Returns
    /// `Ok(None)` when valid, or `Ok(Some(reason))` when definitively incomplete/corrupt/mismatched.
    pub async fn verify_held(&self, entry: &Entry) -> Result<Option<String>, Error> {
        let host_ctx =
            self.host.upgrade().ok_or_else(|| anyhow::anyhow!("ephemeral host context dropped"))?;
        #[cfg(any(test, feature = "testing"))]
        self.verify_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let check = || async {
            let exists = aio::exists(&entry.path).await?;
            if !exists {
                return Ok(Some(format!("{} does not exist", entry.path.display())));
            }
            verify_dir_on(&host_ctx, &entry.path, entry).await
        };
        match check().await? {
            None => Ok(None),
            Some(_) => check().await,
        }
        .with_context(|| format!("verifying {}", entry.path.display()))
    }
}

/// The largest description of a cell directory [`verify_dir_on`] reads: a description is a few lines.
pub const DESCRIPTION_MOST: u64 = 64 << 10;

/// Maximum byte size accepted when reading or writing fixed-size incarnation or acceptance records
/// under `ephemeral_host` so a damaged or oversized file cannot exhaust memory at startup (review
/// 394 #2398, review 397 #2429).
const MAX_FIXED_RECORD_BYTES: u64 = 64 << 10;

/// Maximum byte size accepted when writing (`Host::note`) or reading (`Host::entry`/`Host::entries`)
/// variable-size `Entry` journal records (1 MiB, matching `local_cell::MAX_START_BYTES`), so
/// encoder and decoder enforce the same bound and boot recovery never allocates unbounded memory
/// (review 397 #2429, review 400 #2446, review 402 #2450).
const MAX_ENTRY_RECORD_BYTES: u64 = 1 << 20;

/// Timeout for unwrapping an ephemeral cell's wrapped keys through the host KMS during
/// verification.
const VERIFY_KEY_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

/// Expected ephemeral cell identity for [`verify_ephemeral_dir_on`].
enum ExpectedEphemeral<'a> {
    Forked(&'a Entry),
    Standalone { child: CellId },
}

impl ExpectedEphemeral<'_> {
    fn child(&self) -> CellId {
        match self {
            Self::Forked(entry) => entry.child,
            Self::Standalone { child } => *child,
        }
    }

    fn origin(&self) -> Option<Origin> {
        match self {
            Self::Forked(entry) => Some(entry.origin),
            Self::Standalone { .. } => None,
        }
    }
}

/// Decoded unauthenticated metadata read from a cell directory prior to KMS key unwrapping.
struct UnverifiedCheckpoint {
    checkpoint_bytes: Vec<u8>,
    checkpoint: local_cell::LocalCheckpoint,
    bucket_url: String,
    origin: Option<Origin>,
}

/// Reads and validates a cell directory's description and unauthenticated `local-checkpoint`
/// before unwrapping keys through the host KMS.
async fn read_unverified_checkpoint(
    host_ctx: &crate::Host,
    dir: &Path,
    expected: ExpectedEphemeral<'_>,
) -> Result<Result<UnverifiedCheckpoint, String>, Error> {
    let local = host_ctx.local();
    if host_fs::blocking_async(|| local_cell::unmade_host_on(local, dir)).await? {
        return Ok(Err(format!("{} is no cell made whole", dir.display())));
    }
    let description = dir.join(local_cell::DESCRIPTION);
    let desc_meta = match aio::symlink_metadata(&description).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Err(format!("{} has no description", dir.display())));
        }
        Err(err) => return Err(err.into()),
    };
    if !desc_meta.is_file() {
        return Ok(Err(format!("{}'s description is not a regular file", dir.display())));
    }
    let len = desc_meta.len();
    if len > DESCRIPTION_MOST {
        return Ok(Err(format!("its description is {len} bytes, past {DESCRIPTION_MOST}")));
    }
    let is_io_err = |err: &Error| {
        err.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() != std::io::ErrorKind::NotFound)
        })
    };
    let ephemeral = match host_fs::blocking_async(|| local_cell::host_ephemeral(dir)).await {
        Ok(ephemeral) => ephemeral,
        Err(err) if is_io_err(&err) => return Err(err),
        Err(err) => return Ok(Err(format!("{} description is invalid: {err:#}", dir.display()))),
    };
    if !ephemeral {
        return Ok(Err(format!("{} is no ephemeral cell's", dir.display())));
    }
    let child = expected.child();
    let cell = match host_fs::blocking_async(|| local_cell::host_cell(dir)).await {
        Ok(cell) => cell,
        Err(err) if is_io_err(&err) => return Err(err),
        Err(err) => return Ok(Err(format!("{} description is invalid: {err:#}", dir.display()))),
    };
    if cell != child {
        return Ok(Err(format!("{} is cell {cell}'s, not {child}'s", dir.display())));
    }
    let bucket = match host_fs::blocking_async(|| local_cell::host_bucket(dir)).await {
        Ok(bucket) => bucket,
        Err(err) if is_io_err(&err) => return Err(err),
        Err(err) => return Ok(Err(format!("{} description is invalid: {err:#}", dir.display()))),
    };
    let bucket_url = match expected {
        ExpectedEphemeral::Forked(entry) => {
            if bucket.as_deref() != Some(entry.bucket.as_str()) {
                return Ok(Err(format!("it names bucket {bucket:?}, not its parent's")));
            }
            entry.bucket.clone()
        }
        ExpectedEphemeral::Standalone { .. } => match bucket {
            Some(url) => url,
            None => {
                host_fs::blocking_async(|| crate::host_cell::bucket_for_on(host_ctx, dir)).await?
            }
        },
    };
    let checkpoint_path = dir.join(local_cell::LOCAL_CHECKPOINT);
    let checkpoint_meta = match aio::symlink_metadata(&checkpoint_path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Err(format!("{} has no local-checkpoint", dir.display())));
        }
        Err(err) => return Err(err.into()),
    };
    if !checkpoint_meta.is_file() {
        return Ok(Err(format!("{}'s local-checkpoint is not a regular file", dir.display())));
    }
    let checkpoint_len = checkpoint_meta.len();
    if checkpoint_len > local_cell::MAX_LOCAL_CHECKPOINT_BYTES {
        return Ok(Err(format!(
            "its local-checkpoint is {checkpoint_len} bytes, past {}",
            local_cell::MAX_LOCAL_CHECKPOINT_BYTES
        )));
    }
    let mut ckpt_opts = aio::OpenOptions::new();
    ckpt_opts.read(true);
    #[cfg(unix)]
    {
        ckpt_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match ckpt_opts.open(&checkpoint_path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Err(format!("{} has no local-checkpoint", dir.display())));
        }
        Err(err) => return Err(err.into()),
    };
    let fd_meta = file.metadata().await?;
    if !fd_meta.is_file() {
        return Ok(Err(format!("{}'s local-checkpoint is not a regular file", dir.display())));
    }
    let mut checkpoint_bytes = Vec::new();
    let max_read = local_cell::MAX_LOCAL_CHECKPOINT_BYTES.saturating_add(1);
    file.read_to_end_bounded(&mut checkpoint_bytes, max_read).await?;
    if checkpoint_bytes.len() as u64 > local_cell::MAX_LOCAL_CHECKPOINT_BYTES {
        return Ok(Err(format!(
            "its local-checkpoint grew past {} bytes",
            local_cell::MAX_LOCAL_CHECKPOINT_BYTES
        )));
    }
    let checkpoint = match local_cell::LocalCheckpoint::decode_unauthenticated(&checkpoint_bytes) {
        Ok(checkpoint) => checkpoint,
        Err(err) => return Ok(Err(format!("its local-checkpoint is invalid: {err:#}"))),
    };
    match expected {
        ExpectedEphemeral::Forked(entry) => {
            let Some(parent) = checkpoint.parent() else {
                return Ok(Err(format!(
                    "{}'s local-checkpoint names no parent origin, expected {:?}",
                    dir.display(),
                    entry.origin
                )));
            };
            let actual = Origin { parent: parent.cell, at: parent.at, epoch: parent.epoch };
            if actual != entry.origin {
                return Ok(Err(format!(
                    "{}'s local-checkpoint names parent origin {actual:?}, not {:?}",
                    dir.display(),
                    entry.origin
                )));
            }
        }
        ExpectedEphemeral::Standalone { .. } => {
            if let Some(parent) = checkpoint.parent() {
                return Ok(Err(format!(
                    "{}'s local-checkpoint names parent {parent:?}, expected standalone",
                    dir.display()
                )));
            }
        }
    }
    Ok(Ok(UnverifiedCheckpoint {
        checkpoint_bytes,
        checkpoint,
        bucket_url,
        origin: expected.origin(),
    }))
}

/// Unwraps the ephemeral cell's wrapped keys through `host_ctx`'s KMS so checkpoint and segment
/// verification matches `Segments::open` (review 402 #2453). Returns `Ok(Err(reason))` for
/// definitively invalid/corrupt key metadata and `Err(err)` for transient KMS/runtime errors.
async fn unwrap_ephemeral_ring(
    host_ctx: &crate::Host,
    dir: &Path,
    bucket_url: &str,
    child: CellId,
    origin: Option<Origin>,
    checkpoint: &local_cell::LocalCheckpoint,
) -> Result<Result<Arc<bucket_cell::keys::Ring>, String>, Error> {
    let promote_keys = match local_cell::upload::ephemeral_promote_keys(checkpoint) {
        Ok(keys) => keys,
        Err(err) => {
            return Ok(Err(format!(
                "{}'s local-checkpoint has invalid keys: {err:#}",
                dir.display()
            )));
        }
    };
    let bucket = crate::host_cell::bucket_in(host_ctx.host_cells(), bucket_url)?;
    let runtime = crate::bucket::runtime_on(host_ctx)?;
    match tokio::time::timeout(
        VERIFY_KEY_BOUND,
        local_cell::upload::open_ephemeral_ring(&bucket, &runtime, child, origin, &promote_keys),
    )
    .await
    {
        Ok(Ok(ring)) => Ok(Ok(ring)),
        Ok(Err(local_cell::upload::Failure::Bucket(
            err @ (bucket_cell::Error::Corrupt(_)
            | bucket_cell::Error::Inherited { .. }
            | bucket_cell::Error::Format { .. }),
        ))) => Ok(Err(format!("{}'s ephemeral keys failed verification: {err:#}", dir.display()))),
        Ok(Err(err)) => Err(err.into()),
        Err(_) => Err(anyhow::anyhow!("unwrapping ephemeral keys for {child} timed out")),
    }
}

/// Reads exactly `out.len()` bytes starting at `offset` from `file` (opened with
/// `bucket_cell::direct::bypass`), returning `UnexpectedEof` if the file ends before
/// `offset + out.len()` instead of silently zero-filling past EOF (review 402 #2452).
async fn read_direct_exact(
    file: &aio::File,
    out: &mut [u8],
    offset: u64,
    scratch: &mut bucket_cell::direct::Buffer,
) -> std::io::Result<()> {
    use bucket_cell::direct::DIRECT_BLOCK;
    if out.is_empty() {
        return Ok(());
    }
    let end = offset.checked_add(out.len() as u64).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "read offset overflow")
    })?;
    let aligned_start = (offset / DIRECT_BLOCK) * DIRECT_BLOCK;
    let aligned_end = end.div_ceil(DIRECT_BLOCK) * DIRECT_BLOCK;
    let span = usize::try_from(aligned_end - aligned_start).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "aligned read span overflow")
    })?;
    if scratch.bytes().len() < span {
        *scratch = bucket_cell::direct::Buffer::new(span);
    }
    let buf = &mut scratch.bytes_mut()[..span];
    let mut done = 0usize;
    while aligned_start + (done as u64) < end {
        match file.read_at(&mut buf[done..], aligned_start + (done as u64)).await {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Ok(n) => done += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    let skip = (offset - aligned_start) as usize;
    out.copy_from_slice(&buf[skip..skip + out.len()]);
    Ok(())
}

/// Reads exactly `len` sector-aligned bytes at sector-aligned `offset` directly into `buf`
/// (bypassing the page cache), returning `UnexpectedEof` on short reads (review 402 #2452).
async fn read_direct_aligned_exact(
    file: &aio::File,
    buf: &mut bucket_cell::direct::Buffer,
    offset: u64,
    len: usize,
) -> std::io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    if buf.bytes().len() < len {
        *buf = bucket_cell::direct::Buffer::new(len);
    }
    let slice = &mut buf.bytes_mut()[..len];
    let mut done = 0usize;
    while done < len {
        match file.read_at(&mut slice[done..], offset + (done as u64)).await {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Ok(n) => done += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Returns whether any byte in `range` of `file` falls inside a sparse/punched hole according to
/// `SEEK_HOLE` (review 402 #2452).
#[cfg(all(unix, not(madsim)))]
async fn has_sparse_hole(file: &aio::File, range: std::ops::Range<u64>) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    if range.is_empty() {
        return Ok(false);
    }
    let Ok(start) = libc::off_t::try_from(range.start) else {
        return Ok(false);
    };
    host_fs::blocking_async(|| {
        // SAFETY: `file` is a valid open regular file descriptor; `SEEK_HOLE` performs no pointer
        // dereference, and all reads use positional `pread`/`read_at` independent of the fd offset.
        let hole = unsafe { libc::lseek(file.as_inner().as_raw_fd(), start, libc::SEEK_HOLE) };
        if hole < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENXIO) => Ok(true),
                Some(libc::EINVAL | libc::EOPNOTSUPP) => Ok(false),
                _ => Err(err),
            };
        }
        let Ok(hole) = u64::try_from(hole) else {
            return Ok(false);
        };
        Ok(hole < range.end)
    })
    .await
}

#[cfg(not(all(unix, not(madsim))))]
async fn has_sparse_hole(_file: &aio::File, _range: std::ops::Range<u64>) -> std::io::Result<bool> {
    Ok(false)
}

/// Authenticates `checkpoint_bytes` and every live local segment under `ring` via direct I/O
/// (review 273 #1511, review 397 #2428, review 400 #2442-#2444, #2447, review 402 #2451-#2453,
/// #2459).
async fn verify_ephemeral_segments_under(
    dir: &Path,
    child: CellId,
    checkpoint_bytes: &[u8],
    ring: &bucket_cell::keys::Ring,
) -> Result<Option<String>, Error> {
    use bucket_cell::direct::DIRECT_BLOCK;
    let cell_keys = ring.of(child.id);
    let checkpoint = match local_cell::LocalCheckpoint::decode_under(checkpoint_bytes, &cell_keys) {
        Ok(checkpoint) => checkpoint,
        Err(err) => {
            return Ok(Some(format!(
                "{}'s local-checkpoint failed key authentication: {err:#}",
                dir.display()
            )));
        }
    };
    let required = match checkpoint.required_segment_extents(child) {
        Ok(extents) => extents,
        Err(err) => {
            return Ok(Some(format!(
                "{}'s local-checkpoint has invalid segment references: {err:#}",
                dir.display()
            )));
        }
    };
    const VERIFY_CHUNK: usize = 64 << 10;
    let mut scratch = bucket_cell::direct::Buffer::new(VERIFY_CHUNK);
    let mut part_buf = bucket_cell::direct::Buffer::new(VERIFY_CHUNK);
    for (rel, (_seg_number, extents)) in required {
        let seg_path = dir.join(&rel);
        let meta = match aio::symlink_metadata(&seg_path).await {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Some(format!("{} is missing live segment {rel}", dir.display())));
            }
            Err(err) => return Err(err.into()),
        };
        if !meta.is_file() {
            return Ok(Some(format!(
                "{}'s live segment {rel} is not a regular file",
                dir.display()
            )));
        }
        let mut opts = aio::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match opts.open(&seg_path).await {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Some(format!("{} is missing live segment {rel}", dir.display())));
            }
            Err(err) => return Err(err.into()),
        };
        let fd_meta = file.metadata().await?;
        if !fd_meta.is_file() {
            return Ok(Some(format!(
                "{}'s live segment {rel} is not a regular file",
                dir.display()
            )));
        }
        let file_len = fd_meta.len();
        if file_len < extent_frame::TRAILER {
            return Ok(Some(format!(
                "{}'s live segment {rel} is truncated ({file_len} bytes)",
                dir.display()
            )));
        }
        if file_len > local_cell::MAX_FRAMED_BYTES {
            return Ok(Some(format!(
                "{}'s live segment {rel} is {file_len} bytes, past {}",
                dir.display(),
                local_cell::MAX_FRAMED_BYTES
            )));
        }
        host_fs::blocking_async(|| bucket_cell::direct::bypass(file.as_inner(), &seg_path)).await?;
        let mut trailer = [0u8; extent_frame::TRAILER as usize];
        if let Err(err) =
            read_direct_exact(&file, &mut trailer, file_len - extent_frame::TRAILER, &mut scratch)
                .await
        {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                return Ok(Some(format!(
                    "{}'s live segment {rel} truncated while reading trailer",
                    dir.display()
                )));
            }
            return Err(err.into());
        }
        let frame = match extent_frame::Frame::of_trailer(&trailer) {
            Ok(frame) => frame,
            Err(err) => {
                return Ok(Some(format!(
                    "{}'s live segment {rel} has invalid frame trailer: {err}",
                    dir.display()
                )));
            }
        };
        if frame.size() != file_len {
            return Ok(Some(format!(
                "{}'s live segment {rel} length {file_len} does not match framed size {}",
                dir.display(),
                frame.size()
            )));
        }
        if !matches!(frame.encryption, extent_frame::Encryption::Sectors { .. }) {
            return Ok(Some(format!(
                "{}'s live segment {rel} is not framed as Encryption::Sectors",
                dir.display()
            )));
        }
        let tail = frame.tail();
        let Ok(tail_len) = usize::try_from(tail.end - tail.start) else {
            return Ok(Some(format!(
                "{}'s live segment {rel} tail length overflows usize",
                dir.display()
            )));
        };
        let mut tail_bytes = vec![0u8; tail_len];
        if let Err(err) = read_direct_exact(&file, &mut tail_bytes, tail.start, &mut scratch).await
        {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                return Ok(Some(format!(
                    "{}'s live segment {rel} truncated while reading tail",
                    dir.display()
                )));
            }
            return Err(err.into());
        }
        // Authenticate the part table and verify key availability under the cell's real keys,
        // matching `Segments::open` (`read_parts`; review 402 #2453).
        let parts = match extent_frame::Parts::of_suffix(&tail_bytes, &cell_keys) {
            Ok(parts) => parts,
            Err(err) => {
                return Ok(Some(format!(
                    "{}'s live segment {rel} failed keyed part-table verification: {err}",
                    dir.display()
                )));
            }
        };
        let footer_len = match usize::try_from(frame.footer_len) {
            Ok(len) if len <= tail_bytes.len() => len,
            _ => {
                return Ok(Some(format!(
                    "{}'s live segment {rel} footer length past tail",
                    dir.display()
                )));
            }
        };
        let footer_bytes = match parts.check_footer(&tail_bytes[..footer_len]) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Ok(Some(format!(
                    "{}'s live segment {rel} has corrupt or unauthentic footer: {err}",
                    dir.display()
                )));
            }
        };
        let footer = match extent_frame::segment::Footer::decode(
            footer_bytes,
            bucket_cell::layout::FORMAT,
        ) {
            Ok(footer) => footer,
            Err(err) => {
                return Ok(Some(format!(
                    "{}'s live segment {rel} failed footer decode: {err}",
                    dir.display()
                )));
            }
        };
        // WAL-recovered ephemeral segments legitimately carry provisional footer segment `0` under
        // their actual local file number (review 400 #2442), so verify `footer.cell` and exact
        // `(ExtentId, offset, len)` tuple membership in `footer.contents.runs()` (including
        // continued runs) to reject swapped segments of the same cell (review 402 #2451).
        if footer.cell != child {
            return Ok(Some(format!(
                "{}'s live segment {rel} footer names cell {} instead of {child}",
                dir.display(),
                footer.cell,
            )));
        }
        if let Err(err) = footer.validate_runs_within(frame.data_len) {
            return Ok(Some(format!(
                "{}'s live segment {rel} footer runs out of bounds: {err}",
                dir.display()
            )));
        }
        let footer_runs: std::collections::HashSet<(extent_device::ExtentId, u64, u64)> =
            footer.contents.runs().copied().collect();
        let mut by_part: std::collections::BTreeMap<u64, Vec<std::ops::Range<u64>>> =
            std::collections::BTreeMap::new();
        for &(extent, offset, len) in &extents {
            let end = offset + len;
            if end > frame.data_len || end > frame.stored_len {
                return Ok(Some(format!(
                    "{}'s live segment {rel} data/stored length ({}/{}) is shorter than live \
                     extent {extent:?} ({offset}..{end})",
                    dir.display(),
                    frame.data_len,
                    frame.stored_len,
                )));
            }
            if !footer_runs.contains(&(extent, offset, len)) {
                return Ok(Some(format!(
                    "{}'s live segment {rel} footer does not contain live extent {extent:?} \
                     ({offset}..{end})",
                    dir.display(),
                )));
            }
            if len == 0 {
                continue;
            }
            if !offset.is_multiple_of(DIRECT_BLOCK) || !len.is_multiple_of(DIRECT_BLOCK) {
                return Ok(Some(format!(
                    "{}'s live segment {rel} live extent {extent:?} ({offset}..{end}) is not \
                     sector-aligned",
                    dir.display(),
                )));
            }
            for part_idx in frame.parts_of(offset..end) {
                let place = frame.part(part_idx);
                let sub_start = offset.max(place.start);
                let sub_end = end.min(place.end);
                if sub_start < sub_end {
                    by_part.entry(part_idx).or_default().push(sub_start..sub_end);
                }
            }
        }
        for (part_idx, subranges) in by_part {
            let part = match parts.part(part_idx) {
                Ok(part) => part,
                Err(err) => {
                    return Ok(Some(format!(
                        "{}'s live segment {rel} missing part {part_idx}: {err}",
                        dir.display()
                    )));
                }
            };
            if part.stored.encoding != extent_frame::Encoding::Raw
                || part.stored.offset != part.place.start
                || part.stored.len != part.len()
                || !part.stored.offset.is_multiple_of(DIRECT_BLOCK)
                || !part.stored.len.is_multiple_of(DIRECT_BLOCK)
                || part
                    .stored
                    .offset
                    .checked_add(part.stored.len)
                    .is_none_or(|e| e > frame.stored_len)
            {
                return Ok(Some(format!(
                    "{}'s live segment {rel} part {part_idx} has invalid Sectors layout",
                    dir.display()
                )));
            }
            // Because `required_segment_extents` already rejected overlapping ranges, the sum of
            // clipped subranges equals `part.len()` iff the entire part is live (no dead/punched
            // sectors). Verify wholly-live parts against both their stored CRC and HMAC tag via
            // `part.open`; for partially-live parts (which may legitimately have punched dead
            // sectors), check `SEEK_HOLE`, exact direct reads, and non-zero ciphertext sectors
            // across live ranges (review 402 #2452, #2453, #2459).
            let live_bytes: u64 = subranges.iter().map(|r| r.end - r.start).sum();
            if live_bytes == part.len() {
                let Ok(part_len) = usize::try_from(part.stored.len) else {
                    return Ok(Some(format!(
                        "{}'s live segment {rel} part {part_idx} length overflows usize",
                        dir.display()
                    )));
                };
                if let Err(err) =
                    read_direct_aligned_exact(&file, &mut part_buf, part.stored.offset, part_len)
                        .await
                {
                    if err.kind() == std::io::ErrorKind::UnexpectedEof {
                        return Ok(Some(format!(
                            "{}'s live segment {rel} truncated while reading part {part_idx}",
                            dir.display()
                        )));
                    }
                    return Err(err.into());
                }
                if let Err(err) = part
                    .stored
                    .check_mut(&mut part_buf.bytes_mut()[..part_len])
                    .map_err(extent_frame::Error::from)
                    .and_then(|checked| part.open(checked))
                {
                    return Ok(Some(format!(
                        "{}'s live segment {rel} part {part_idx} failed integrity check: {err}",
                        dir.display()
                    )));
                }
            } else {
                for range in subranges {
                    if has_sparse_hole(&file, range.clone()).await? {
                        return Ok(Some(format!(
                            "{}'s live segment {rel} has a sparse hole in live extent range \
                             {}..{}",
                            dir.display(),
                            range.start,
                            range.end
                        )));
                    }
                    let mut pos = range.start;
                    while pos < range.end {
                        let take = (range.end - pos).min(VERIFY_CHUNK as u64) as usize;
                        if let Err(err) =
                            read_direct_aligned_exact(&file, &mut scratch, pos, take).await
                        {
                            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                                return Ok(Some(format!(
                                    "{}'s live segment {rel} truncated while reading live range \
                                     {}..{}",
                                    dir.display(),
                                    range.start,
                                    range.end
                                )));
                            }
                            return Err(err.into());
                        }
                        if scratch.bytes()[..take]
                            .chunks_exact(DIRECT_BLOCK as usize)
                            .any(|sector| sector.iter().all(|&b| b == 0))
                        {
                            return Ok(Some(format!(
                                "{}'s live segment {rel} contains zeroed/sparse live sector in \
                                 {}..{}",
                                dir.display(),
                                pos,
                                pos + (take as u64)
                            )));
                        }
                        pos += take as u64;
                    }
                }
            }
        }
    }
    Ok(None)
}

/// Shared keyed ephemeral directory verifier for forked (`ExpectedEphemeral::Forked`) and
/// standalone (`ExpectedEphemeral::Standalone`) ephemeral cells.
async fn verify_ephemeral_dir_on(
    host_ctx: &crate::Host,
    dir: &Path,
    expected: ExpectedEphemeral<'_>,
) -> Result<Option<String>, Error> {
    let child = expected.child();
    let unverified = match read_unverified_checkpoint(host_ctx, dir, expected).await? {
        Ok(unverified) => unverified,
        Err(reason) => return Ok(Some(reason)),
    };
    let ring = match unwrap_ephemeral_ring(
        host_ctx,
        dir,
        &unverified.bucket_url,
        child,
        unverified.origin,
        &unverified.checkpoint,
    )
    .await?
    {
        Ok(ring) => ring,
        Err(reason) => return Ok(Some(reason)),
    };
    verify_ephemeral_segments_under(dir, child, &unverified.checkpoint_bytes, &ring).await
}

/// Why the cell directory at `dir` is not `entry`'s ephemeral cell, whole, authenticated under its
/// cell keys, if it is not: its description, `local-checkpoint`, parent origin, wrapped keys, and
/// every live segment referenced by its checkpoint (boards 8455, 15174, 15554; review 402
/// #2451-#2453, #2459). Returns `Ok(None)` when valid, `Ok(Some(reason))` when definitively
/// invalid/corrupt/mismatched, and `Err(err)` on transient disk/KMS/runtime errors.
pub async fn verify_dir_on(
    host_ctx: &crate::Host,
    dir: &Path,
    entry: &Entry,
) -> Result<Option<String>, Error> {
    verify_ephemeral_dir_on(host_ctx, dir, ExpectedEphemeral::Forked(entry)).await
}

/// Like [`verify_dir_on`], for a standalone (parentless) ephemeral cell directory (review 402
/// #2460).
pub async fn verify_standalone_on(
    host_ctx: &crate::Host,
    dir: &Path,
    child: CellId,
) -> Result<Option<String>, Error> {
    verify_ephemeral_dir_on(host_ctx, dir, ExpectedEphemeral::Standalone { child }).await
}

/// Whether the cell directory at `entry`'s path is its ephemeral cell's, whole.
async fn held(local: &Arc<local_cell::Host>, entry: &Entry) -> Result<bool, Error> {
    // A `stat` that fails says neither, as its docs say (board 5721): never "not held", which
    // would retire the reference of a cell still here (board 14795).
    if !aio::exists(&entry.path).await? {
        return Ok(false);
    }
    held_at(local, entry).await
}

async fn held_at(local: &Arc<local_cell::Host>, entry: &Entry) -> Result<bool, Error> {
    host_fs::blocking_async(|| {
        if local_cell::unmade_host_on(local, &entry.path)? {
            return Ok(false);
        }
        if local_cell::host_local_checkpoint_on(local, &entry.path)?.is_none() {
            return Ok(false);
        }
        Ok(local_cell::host_cell(&entry.path)? == entry.child)
    })
    .await
}

/// `value` as a file of the host's ephemeral cells' directory holds it: its version's line, then
/// its JSON.
pub fn encode(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut bytes = format!("{HEADER}{}\n", FORMAT.current).into_bytes();
    serde_json::to_writer(&mut bytes, value)?;
    Ok(bytes)
}

/// Like [`encode`], rejecting encoded records exceeding `max_bytes` so the writer enforces the
/// same size bound as [`read_bounded`] (review 397 #2429, review 402 #2450).
fn encode_bounded(value: &impl Serialize, max_bytes: u64) -> Result<Vec<u8>, Error> {
    let bytes = encode(value)?;
    if bytes.len() as u64 > max_bytes {
        bail!(
            "encoded ephemeral host record of {} bytes exceeds {max_bytes} byte limit",
            bytes.len()
        );
    }
    Ok(bytes)
}

/// What the file at `path` of the host's ephemeral cells' directory holds, as [`encode_bounded`]
/// wrote it: none if it is not there, bounded by [`MAX_ENTRY_RECORD_BYTES`].
async fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, Error> {
    read_bounded(path, MAX_ENTRY_RECORD_BYTES).await
}

/// Maximum byte length of the version header line (`"cladefs ephemeral host <u32>\n"`).
const MAX_HEADER_LINE_BYTES: u64 = 128;

/// Reads a regular file under the ephemeral host directory, enforcing `max_bytes` before reading
/// or deserializing so damaged/oversized files cannot exhaust memory at startup (review 394 #2398,
/// review 397 #2429, review 400 #2446, review 402 #2450). Validates the bounded header line first
/// so bad-header files within `max_bytes` fail without buffering the rest of the file.
async fn read_bounded<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<T>, Error> {
    let meta = match aio::symlink_metadata(path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Error::new(err).context(format!("reading {}", path.display()))),
    };
    if !meta.is_file() {
        bail!("reading {}: not a regular file", path.display());
    }
    if meta.len() > max_bytes {
        bail!("reading {}: {} bytes exceeds {max_bytes} byte limit", path.display(), meta.len());
    }
    let mut opts = aio::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Error::new(err).context(format!("reading {}", path.display()))),
    };
    let fd_meta = file.metadata().await.with_context(|| format!("reading {}", path.display()))?;
    if !fd_meta.is_file() {
        bail!("reading {}: not a regular file", path.display());
    }
    if fd_meta.len() > max_bytes {
        bail!("reading {}: {} bytes exceeds {max_bytes} byte limit", path.display(), fd_meta.len());
    }
    let first_limit = MAX_HEADER_LINE_BYTES.min(max_bytes.saturating_add(1));
    let mut buf = Vec::with_capacity(fd_meta.len().min(first_limit) as usize);
    let n = file
        .read_to_end_bounded(&mut buf, first_limit)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    if n == 0 {
        return Err(Error::new(Format { found: String::new() })
            .context(format!("reading {}", path.display())));
    }
    let newline_pos = buf.iter().position(|&b| b == b'\n');
    let line = match newline_pos {
        Some(pos) => &buf[..pos],
        None => &buf[..],
    };
    let version =
        parse_header_version(line).with_context(|| format!("reading {}", path.display()))?;
    FORMAT.check(version).with_context(|| format!("reading {}", path.display()))?;
    let Some(pos) = newline_pos else {
        bail!("reading {}: truncated after header", path.display());
    };
    let header_end = pos + 1;
    if (n as u64) == first_limit && (buf.len() as u64) <= max_bytes {
        let remaining_limit = max_bytes.saturating_sub(buf.len() as u64);
        let more_cap = fd_meta.len().saturating_sub(buf.len() as u64).min(remaining_limit) as usize;
        buf.reserve(more_cap);
        file.read_to_end_bounded(&mut buf, remaining_limit.saturating_add(1))
            .await
            .with_context(|| format!("reading {}", path.display()))?;
    }
    if buf.len() as u64 > max_bytes {
        bail!("reading {}: grew past {max_bytes} byte limit", path.display());
    }
    Ok(Some(
        serde_json::from_slice(&buf[header_end..])
            .with_context(|| format!("reading {}", path.display()))?,
    ))
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_header_version(found: &[u8]) -> Result<u32, Error> {
    let version = std::str::from_utf8(found)
        // Only numeric staging names participate in this scan.
        .ok()
        .and_then(|line| line.strip_prefix(HEADER))
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        // Only numeric staging names participate in this scan.
        .and_then(|digits| digits.parse::<u32>().ok());
    let Some(version) = version else {
        let found = String::from_utf8_lossy(found).chars().take(64).collect();
        return Err(Error::new(Format { found }));
    };
    Ok(version)
}

/// What a file of the host's ephemeral cells' directory holds, `bytes`: failing if its first line
/// names no version of [`FORMAT`] ([`Format`]), one this build doesn't read
/// ([`formats::Refused`]), or if it is not whole (board 8461). Its bytes are untrusted (AGENTS.md,
/// Trust boundaries): split once, the version's digits alone parsed.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    let mut lines = bytes.splitn(2, |&byte| byte == b'\n');
    let found = lines.next().unwrap_or_default();
    let version = parse_header_version(found)?;
    let json = lines.next().unwrap_or_default();
    FORMAT.check(version)?;
    // Version 2's types are the current ones. A later version keeps them, as they are, decodes
    // the files of 2 into them here, and converts them to its own.
    Ok(serde_json::from_slice(json)?)
}

/// Whether `path` is a staged temp file written by [`write_durably`] (legacy `*.new` or
/// per-call `<name>.new.<hex>`, board 11556).
fn is_staged(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".new") || name.contains(".new."))
}

/// Whether `path` is a staged temp file specifically for [`INCARNATION`] (`incarnation.new` or
/// `incarnation.new.<16 lowercase hex digits>`), matching [`staged_path`] without deleting
/// unrelated files in the host root directory (review #957 #5481).
fn is_staged_incarnation(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if name == "incarnation.new" {
        return true;
    }
    name.strip_prefix("incarnation.new.").is_some_and(|hex| {
        hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Builds a unique sibling staging path for `path` by appending `.new.<rand>` to the full
/// filename instead of calling `Path::with_extension` (which stripped `.<cell_id>` from
/// `<tenant>.<cell_id>` and collided every concurrent writer of the same tenant on `<tenant>.new`,
/// board 11556).
fn staged_path(path: &Path) -> Result<PathBuf, Error> {
    let mut name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no filename", path.display()))?
        .to_os_string();
    name.push(format!(".new.{:016x}", node_local::sim_random_u64().unwrap_or_else(rand::random)));
    Ok(path.with_file_name(name))
}

/// Writes `bytes` to `staged`, syncs it, renames it over `path`, and syncs the parent directory.
async fn write_staged_durably(staged: &Path, path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use aio::WriteStep;
    aio::write_durably(
        staged,
        path,
        bytes,
        aio::Staging::Sequential,
        || renamed_parent(path),
        |step, err| {
            let context = match step {
                WriteStep::Create => format!("creating staged file {}", staged.display()),
                WriteStep::Write => format!("writing staged file {}", staged.display()),
                WriteStep::SyncFile => format!("syncing staged file {}", staged.display()),
                WriteStep::Rename => format!("renaming {} to {}", staged.display(), path.display()),
                WriteStep::SyncDir(dir) => format!("syncing directory {}", dir.display()),
            };
            Error::new(err).context(context)
        },
    )
    .await
}

fn renamed_parent(path: &Path) -> Result<&Path, Error> {
    let Some(parent) = path.parent() else { bail!("{} has no directory", path.display()) };
    // An acceptance renamed into place, its directory not synced: a power cut may lose it, so a
    // migration's target writes it again before it notes the cell taken (board 10705).
    fail::fail_point!("ephemeral_host::entry_renamed", parent.ends_with(CELLS), |_| {
        Err(anyhow::anyhow!("syncing {}: failpoint entry_renamed", parent.display()))
    });
    fail::fail_point!("ephemeral_host::accepted_renamed", parent.ends_with(ACCEPTED), |_| {
        Err(anyhow::anyhow!("syncing {}: failpoint accepted_renamed", parent.display()))
    });
    Ok(parent)
}

/// Writes `bytes` to a file at `path`, whole, durably, over any there.
async fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let staged = staged_path(path)?;
    let res = write_staged_durably(&staged, path, bytes).await;
    if res.is_err() {
        // Best-effort cleanup of an uncommitted temp file on error.
        let _ = aio::remove_file(&staged).await;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host's directory keeps its incarnation across openings, and its journal its notes, until
    /// forgotten; a note staged goes as it is listed. Board 6908: an acceptance there but not whole
    /// fails, never read as none.
    #[tokio::test]
    async fn hosts_keep_their_incarnation_and_their_notes() {
        let dir = tempfile::tempdir().unwrap();
        let incarnation = open(dir.path()).await.unwrap().incarnation();
        let host = open(dir.path()).await.unwrap();
        assert_eq!(host.incarnation(), incarnation);
        let child = CellId { tenant: 3, id: 9 };
        let entry = entry(dir.path(), child);
        host.note(&entry).await.unwrap();
        aio::write(dir.path().join(CELLS).join("staged.new"), b"{}").await.unwrap();
        assert_eq!(host.entries().await.unwrap(), vec![entry.clone()]);
        let mut count = 0usize;
        let mut dir_entries = aio::read_dir(dir.path().join(CELLS)).await.unwrap();
        while dir_entries.next_entry().await.unwrap().is_some() {
            count += 1;
        }
        assert_eq!(count, 1);
        assert_eq!(host.entry(child).await.unwrap(), Some(entry));
        host.forget(child).await.unwrap();
        assert_eq!(host.entries().await.unwrap(), vec![]);
        assert!(!host.accepted(0x3c).await.unwrap());
        host.accept(0x3c, child).await.unwrap();
        assert!(open(dir.path()).await.unwrap().accepted(0x3c).await.unwrap());
        assert_eq!(host.accepted_cell(0x3c).await.unwrap(), Some(child));
        assert_eq!(host.accepted_cell(0x3d).await.unwrap(), None);
        let file = host.accepted_path(0x3e);
        assert_eq!(file, dir.path().join(ACCEPTED).join("000000000001y"));
        aio::write(&file, format!("{HEADER}2\n{{\"tenant").as_bytes()).await.unwrap();
        let unread = host.accepted_cell(0x3e).await.map_err(|err| format!("{err:#}"));
        assert_eq!(
            unread,
            Err(format!(
                "reading {}: EOF while parsing a string at line 1 column 8",
                file.display()
            ))
        );
    }

    /// An entry of `child`'s, its cell at `CELL` in `dir`.
    fn entry(dir: &Path, child: CellId) -> Entry {
        Entry {
            child,
            origin: Origin { parent: CellId { tenant: 3, id: 1 }, at: 4, epoch: 1 },
            path: dir.join("cell"),
            bucket: "memory:///e".into(),
            epoch: 0,
            migrating: None,
        }
    }

    /// Board 8461: a file of the host's directory of another format, an older build's, or not
    /// whole, which a durable write never leaves, fails what reads it, the daemon's start among
    /// them (its retiring of references, and its letting go of cells handed over, which list the
    /// entries as `entries` does, failing the boot): never deleted, never
    /// none, the cell directory it names untouched. The cases: each file without the format's line
    /// (as every build before it wrote them), of another format, of a schema this build's does
    /// not know (a field added) and torn after the format's line.
    #[tokio::test]
    async fn files_of_another_format_are_refused_never_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let host = open(dir.path()).await.unwrap();
        let child = CellId { tenant: 3, id: 9 };
        let noted = entry(dir.path(), child);
        aio::create_dir(&noted.path).await.unwrap();
        aio::write(noted.path.join("store"), b"kept").await.unwrap();
        let json = serde_json::to_string(&noted).unwrap();
        let schema = json.replacen('{', "{\"tier\":2,", 1);
        let note = host.entry_path(child);
        assert_eq!(note, dir.path().join(CELLS).join("0000000000003.0000000000009"));
        let refusal = |found: &str| {
            format!(
                "reading {}: a file of no ephemeral host format, its first line {found:?}: refused",
                note.display()
            )
        };
        let unread = |version: u32| {
            format!(
                "reading {}: ephemeral host version {version}: this build reads version 2 alone",
                note.display()
            )
        };
        let cases = [
            (json.clone(), refusal(&json[..64])),
            (format!("cladefs ephemeral host\n{json}"), refusal("cladefs ephemeral host")),
            (format!("cladefs ephemeral host +2\n{json}"), refusal("cladefs ephemeral host +2")),
            (
                format!("cladefs ephemeral host 4294967296\n{json}"),
                refusal("cladefs ephemeral host 4294967296"),
            ),
            (format!("cladefs ephemeral host 0\n{json}"), unread(0)),
            (format!("cladefs ephemeral host 1\n{json}"), unread(1)),
            (format!("cladefs ephemeral host 3\n{json}"), unread(3)),
            (format!("cladefs ephemeral host {}\n{json}", u32::MAX), unread(u32::MAX)),
            (
                format!("{HEADER}2\n{schema}"),
                format!(
                    "reading {}: unknown field `tier`, expected one of `child`, `origin`, `path`, \
                     `bucket`, `epoch`, `migrating` at line 1 column 7",
                    note.display()
                ),
            ),
            (
                format!("{HEADER}2\n{}", &json[..20]),
                format!(
                    "reading {}: EOF while parsing an object at line 1 column 20",
                    note.display()
                ),
            ),
        ];
        for (bytes, refused) in cases {
            aio::write(&note, &bytes).await.unwrap();
            fn said<T>(result: Result<T, Error>) -> Result<(), String> {
                result.map(drop).map_err(|err| format!("{err:#}"))
            }
            assert_eq!(said(host.entry(child).await), Err(refused.clone()), "{bytes}");
            assert_eq!(said(host.entries().await), Err(refused.clone()), "{bytes}");
            let starting = host.retire_stale().await;
            assert_eq!(said(starting), Err(refused), "{bytes}");
            assert_eq!(aio::read(&note).await.unwrap(), bytes.as_bytes(), "the note kept");
            assert_eq!(aio::read(noted.path.join("store")).await.unwrap(), b"kept");
        }

        // An acceptance, and an incarnation, of an older build's: refused alike.
        let accepted = host.accepted_path(0x3e);
        aio::write(&accepted, serde_json::to_vec(&child).unwrap()).await.unwrap();
        let refused = host.accepted_cell(0x3e).await.map_err(|err| format!("{err:#}"));
        let found = serde_json::to_string(&child).unwrap();
        assert_eq!(
            refused,
            Err(format!(
                "reading {}: a file of no ephemeral host format, its first line {found:?}: refused",
                accepted.display()
            ))
        );
        let incarnation = dir.path().join(INCARNATION);
        aio::write(&incarnation, b"12345").await.unwrap();
        let refused = open(dir.path()).await.map(drop).map_err(|err| format!("{err:#}"));
        assert_eq!(
            refused,
            Err(format!(
                "reading {}: a file of no ephemeral host format, its first line \"12345\": \
                 refused",
                incarnation.display()
            ))
        );
        assert_eq!(aio::read(&incarnation).await.unwrap(), b"12345");
    }

    /// The family's golden corpus (doc-28): each kind of file, each kind of entry, as every
    /// version from 2 wrote them, read by this build.
    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<Files>(env!("CARGO_MANIFEST_DIR"));
    }

    struct Files;

    /// An entry of the corpus's, migrating as `migrating` says.
    fn golden_entry(migrating: Option<Migrating>) -> Entry {
        Entry {
            child: CellId { tenant: 0x2f, id: 0x1_0000_0001 },
            origin: Origin { parent: CellId { tenant: 0x2f, id: 7 }, at: 12, epoch: 3 },
            path: "/var/lib/cladefs/cells/c1".into(),
            bucket: "gs://cladefs-golden/cells".into(),
            epoch: 5,
            migrating,
        }
    }

    impl formats::golden::Family for Files {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let receiving = Migrating::Receiving { id: 0x51, token: u64::MAX };
            let handed = Migrating::HandedOver { id: 0x52, peer: "10.0.0.7:7777".into() };
            fn encoded(value: &impl Serialize) -> Vec<u8> {
                encode(value).expect("encoding a corpus's file")
            }
            vec![
                ("incarnation", encoded(&0xfedc_ba98_7654_3211_u64)),
                ("cell", encoded(&golden_entry(None))),
                ("cell-receiving", encoded(&golden_entry(Some(receiving)))),
                ("cell-handed-over", encoded(&golden_entry(Some(handed)))),
                ("accepted", encoded(&CellId { tenant: 0x2f, id: 9 })),
            ]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            // Version 2's decoder, of files saying 2: its types are the current ones.
            if version != 2 || !bytes.starts_with(format!("{HEADER}{version}\n").as_bytes()) {
                return Err(format!("not a file of version {version}"));
            }
            Self::read_as(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::read_as(case, bytes).map(drop)
        }
    }

    impl Files {
        /// `bytes` decoded as the file `case` names, by this build's [`decode`].
        fn read_as(case: &str, bytes: &[u8]) -> Result<String, String> {
            fn said<T: std::fmt::Debug>(decoded: Result<T, Error>) -> Result<String, String> {
                decoded.map(|value| format!("{value:#?}")).map_err(|err| format!("{err:#}"))
            }
            match case {
                "incarnation" => said(decode::<u64>(bytes)),
                "accepted" => said(decode::<CellId>(bytes)),
                _ if case.starts_with("cell") => said(decode::<Entry>(bytes)),
                _ => Err(format!("no file {case}")),
            }
        }
    }

    /// board 11556: concurrent `host.note` calls for distinct cells of the same tenant (alongside
    /// concurrent `host.entries()` scans) must never collide on a shared `<tenant>.new` temp file.
    #[test]
    fn concurrent_notes_for_same_tenant_never_collide() {
        let dir = tempfile::tempdir().unwrap();
        let host = futures::executor::block_on(open(dir.path())).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let mut threads = Vec::new();
        for id in 1..=8u64 {
            let host = Arc::clone(&host);
            let barrier = Arc::clone(&barrier);
            let root = dir.path().to_owned();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                for round in 0..20u64 {
                    let child = CellId { tenant: 0, id: id * 100 + round };
                    futures::executor::block_on(host.note(&entry(&root, child))).unwrap();
                }
            }));
        }
        let reader_host = Arc::clone(&host);
        let reader_barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            reader_barrier.wait();
            for _ in 0..40 {
                futures::executor::block_on(reader_host.entries()).unwrap();
            }
        }));
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(futures::executor::block_on(host.entries()).unwrap().len(), 8 * 20);
    }

    #[tokio::test]
    async fn refuse_decommissioned_checks_each_bucket_url_with_same_number() {
        let dir = tempfile::tempdir().unwrap();
        let host = open(dir.path()).await.unwrap();
        let bucket_a = dir.path().join("bucket-a");
        let bucket_b = dir.path().join("bucket-b");
        aio::create_dir_all(&bucket_a).await.unwrap();
        aio::create_dir_all(&bucket_b).await.unwrap();
        let url_a = format!("file://{}", bucket_a.display());
        let url_b = format!("file://{}", bucket_b.display());

        // Two ephemeral entries referencing distinct named buckets (both `ephemeral_bucket == 0`).
        let mut entry_a = entry(dir.path(), CellId { tenant: 0, id: 1 });
        entry_a.origin.parent = CellId { tenant: 0, id: 100 };
        entry_a.bucket = url_a;
        let mut entry_b = entry(dir.path(), CellId { tenant: 0, id: 2 });
        entry_b.origin.parent = CellId { tenant: 0, id: 200 };
        entry_b.bucket = url_b;
        host.note(&entry_a).await.unwrap();
        host.note(&entry_b).await.unwrap();

        // Decommission this incarnation in whichever bucket `host.entries()` visits SECOND, so the
        // first bucket (not decommissioned) inserts bucket number `0` into `asked`.
        let entries = host.entries().await.unwrap();
        assert_eq!(entries.len(), 2);
        let second_bucket_url = entries[1].bucket.clone();
        let second_parent = entries[1].origin.parent;
        assert_eq!(
            bucket_cell::layout::ephemeral_bucket(entries[0].origin.parent),
            bucket_cell::layout::ephemeral_bucket(second_parent),
        );

        let bucket = crate::host_cell::bucket_in(&host.host_cells, &second_bucket_url).unwrap();
        let tombstone = bucket_cell::layout::decommissioned(
            bucket_cell::layout::ephemeral_bucket(second_parent),
            host.incarnation(),
        );
        bucket_cell::Bucket::put(
            &*bucket,
            &tombstone,
            Default::default(),
            bucket_cell::bucket::PutMode::Create,
        )
        .await
        .unwrap();

        let err = host.retire_stale().await.expect_err(
            "retire_stale must refuse when a second bucket decommissioned this incarnation",
        );
        assert!(
            format!("{err:#}").contains("decommissioned"),
            "expected decommissioned error, got: {err:#}"
        );
    }

    /// Review 394 #2398 & review 397 #2429: `accepted_cells` rejects oversized and non-regular
    /// files in `accepted/`, while variable-size `Entry` journal records over 64 KiB remain
    /// readable for frozen format compatibility.
    #[tokio::test]
    async fn oversized_or_non_regular_acceptance_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let host = open(dir.path()).await.unwrap();
        let big = host.accepted_path(0x99);
        aio::write(&big, vec![b'x'; (MAX_FIXED_RECORD_BYTES as usize) + 1]).await.unwrap();
        let err =
            host.accepted_cells().await.expect_err("oversized acceptance file must be rejected");
        assert!(format!("{err:#}").contains("exceeds"), "unexpected error: {err:#}");
        aio::remove_file(&big).await.unwrap();

        let subdir = host.accepted_path(0x9a);
        aio::create_dir(&subdir).await.unwrap();
        let err = host.accepted_cells().await.expect_err("directory in accepted/ must be rejected");
        assert!(format!("{err:#}").contains("not a regular file"), "unexpected error: {err:#}");
        aio::remove_dir(&subdir).await.unwrap();

        // Variable-size `Entry` records exceeding `MAX_FIXED_RECORD_BYTES` must stay readable.
        let large_entry = Entry {
            child: CellId { tenant: 1, id: 777 },
            path: dir.path().join("cell"),
            origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
            bucket: format!("memory:///{}", "a".repeat((MAX_FIXED_RECORD_BYTES as usize) + 1024)),
            epoch: 1,
            migrating: None,
        };
        host.note(&large_entry).await.unwrap();
        assert_eq!(host.entry(large_entry.child).await.unwrap(), Some(large_entry.clone()));
        assert_eq!(host.entries().await.unwrap(), vec![large_entry]);

        // Review 400 #2446: a large corrupt entry with an invalid header must be rejected on its
        // bounded header line without buffering the whole file.
        let corrupt_child = CellId { tenant: 1, id: 778 };
        let corrupt_path = host.entry_path(corrupt_child);
        aio::write(&corrupt_path, vec![b'Z'; MAX_ENTRY_RECORD_BYTES as usize]).await.unwrap();
        let corrupt_err =
            host.entry(corrupt_child).await.expect_err("corrupt large entry must be rejected");
        assert!(
            corrupt_err.chain().any(|c| c.is::<Format>()),
            "expected Format error on bad header, got: {corrupt_err:#}"
        );
        aio::remove_file(&corrupt_path).await.unwrap();

        // Review 402 #2450 & review 397 #2429: entries exceeding `MAX_ENTRY_RECORD_BYTES` are
        // rejected symmetrically on both write (`Host::note`) and read (even with a valid header
        // followed by a huge JSON string).
        let huge_entry = Entry {
            child: CellId { tenant: 1, id: 779 },
            path: dir.path().join("cell"),
            origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
            bucket: format!("memory:///{}", "b".repeat(MAX_ENTRY_RECORD_BYTES as usize)),
            epoch: 1,
            migrating: None,
        };
        let note_err =
            host.note(&huge_entry).await.expect_err("oversized entry note must be rejected");
        assert!(format!("{note_err:#}").contains("exceeds"), "unexpected error: {note_err:#}");
        let huge_path = host.entry_path(huge_entry.child);
        let mut huge_json = format!("{HEADER}2\n{{\"bucket\":\"").into_bytes();
        huge_json.resize((MAX_ENTRY_RECORD_BYTES as usize) + 1, b'a');
        aio::write(&huge_path, &huge_json).await.unwrap();
        let read_err =
            host.entry(huge_entry.child).await.expect_err("oversized entry must be rejected");
        assert!(format!("{read_err:#}").contains("exceeds"), "unexpected error: {read_err:#}");
        let entries_err = host.entries().await.expect_err("entries() must reject oversized entry");
        assert!(
            format!("{entries_err:#}").contains("exceeds"),
            "unexpected error: {entries_err:#}"
        );
    }

    /// Board 5536: a journal note whose filename does not match its decoded `child` must be
    /// reported as an error by both `entries()` and `entry()` rather than acted on.
    #[tokio::test]
    async fn mismatched_note_filename_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let host = open(dir.path()).await.unwrap();
        let child_a = CellId { tenant: 3, id: 9 };
        let child_b = CellId { tenant: 3, id: 10 };
        let entry_b = Entry {
            child: child_b,
            path: dir.path().join("cell-b"),
            origin: Origin { parent: CellId { tenant: 3, id: 1 }, at: 1, epoch: 1 },
            bucket: "memory:///test".to_owned(),
            epoch: 1,
            migrating: None,
        };
        let bytes = encode_bounded(&entry_b, MAX_ENTRY_RECORD_BYTES).unwrap();
        let wrong_path = host.entry_path(child_a);
        aio::write(&wrong_path, &bytes).await.unwrap();

        let err = host.entries().await.expect_err("entries() must reject filename/child mismatch");
        assert!(format!("{err:#}").contains("expected filename"), "unexpected error: {err:#}");
        let err =
            host.entry(child_a).await.expect_err("entry() must reject filename/child mismatch");
        assert!(format!("{err:#}").contains("expected"), "unexpected error: {err:#}");
        assert!(wrong_path.exists(), "mismatched note must not be silently deleted");
    }

    /// Review #950 #5468: stale staged files in `accepted/` are reaped by `accepted_cells()`
    /// while preserving in-flight staged files, and abandoned staging files queued on drop are
    /// unlinked asynchronously on the next `write_durably`.
    #[tokio::test]
    async fn accepted_staged_files_are_reaped_and_abandoned_drained() {
        let dir = tempfile::tempdir().unwrap();
        let host = open(dir.path()).await.unwrap();
        let child = CellId { tenant: 7, id: 42 };
        host.accept(0x10, child).await.unwrap();

        let stale = dir.path().join(ACCEPTED).join("000000000000g.new.0000000000000001");
        let in_flight = dir.path().join(ACCEPTED).join("000000000000h.new.0000000000000002");
        aio::write(&stale, b"stale").await.unwrap();
        aio::write(&in_flight, b"in-flight").await.unwrap();
        host.staging.lock().unwrap().insert(in_flight.file_name().unwrap().to_os_string());

        let cells = host.accepted_cells().await.unwrap();
        assert!(cells.contains(&child));
        assert!(!aio::exists(&stale).await.unwrap(), "stale accepted staging file must be reaped");
        assert!(
            aio::exists(&in_flight).await.unwrap(),
            "in-flight accepted staging file must not be unlinked"
        );
        host.staging.lock().unwrap().remove(in_flight.file_name().unwrap());

        // Queued abandoned temp path (as pushed by `StagingGuard::drop` on abrupt cancellation)
        // must be unlinked asynchronously on the next `write_durably`.
        host.abandoned.lock().unwrap().push(in_flight.clone());
        host.accept(0x11, child).await.unwrap();
        assert!(
            !aio::exists(&in_flight).await.unwrap(),
            "abandoned staging file must be drained on next durable write"
        );

        // Review #954 #5477 & review #957 #5481: stale `incarnation.new.<16 hex>` in the host
        // root is reaped on open, while unrelated neighboring files are preserved.
        let stale_inc = dir.path().join("incarnation.new.0000000000000003");
        let backup_inc = dir.path().join("incarnation.new.backup");
        let neighbor = dir.path().join("other.new.0000000000000003");
        aio::write(&stale_inc, b"stale").await.unwrap();
        aio::write(&backup_inc, b"keep").await.unwrap();
        aio::write(&neighbor, b"keep").await.unwrap();
        let _reopened = open(dir.path()).await.unwrap();
        assert!(
            !aio::exists(&stale_inc).await.unwrap(),
            "stale incarnation staging file in host root must be reaped by open_on"
        );
        assert!(
            aio::exists(&backup_inc).await.unwrap(),
            "incarnation.new.backup must not be deleted by open_on"
        );
        assert!(
            aio::exists(&neighbor).await.unwrap(),
            "unrelated *.new.<hex> file in host root must not be deleted by open_on"
        );
    }
}
