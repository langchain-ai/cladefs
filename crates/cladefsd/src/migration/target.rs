// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Receiving a migration.

use super::*;
use tokio::time::Instant;

/// cladefs: how many migrations `daemon` takes, prepared and not yet gone (board 8565).
pub(super) fn being_taken(daemon: &Daemon) -> usize {
    daemon.migrations.prepared.lock().unwrap().len()
}

/// cladefs: forgets migration `migration`, being taken here no more (board 8451): what
/// `prepared`, `heard` and `staging` keep of it.
fn forget(daemon: &Daemon, migration: u64) {
    daemon.migrations.prepared.lock().unwrap().remove(&migration);
    daemon.migrations.heard.lock().unwrap().remove(&migration);
    daemon.migrations.staging.lock().unwrap().remove(&migration);
}

/// cladefs: allocates the next monotonic `prep_seq` stamp with Release ordering so any
/// prior `host.note` or `bucket_migrations.receiving.insert` is visible to a `reap_idle` that
/// loaded a cutoff >= this stamp (board 11653).
fn next_prep_seq(daemon: &Daemon) -> u64 {
    daemon.migrations.prep_seq.fetch_add(1, Ordering::AcqRel) + 1
}

/// cladefs: migration `migration`'s staging directory at `staged`, open: the one open, or
/// opened now, counted as its files are written.
fn staging_dir(
    daemon: &Daemon,
    migration: u64,
    staged: &Path,
) -> std::io::Result<local_cell::HostDir> {
    let mut open = daemon.migrations.staging.lock().unwrap();
    if let Some((_, dir)) = open.get(&migration) {
        return Ok(dir.clone());
    }
    let dir = local_cell::HostDir::new_on(daemon.host.local(), staged)?;
    let seq = next_prep_seq(daemon);
    open.insert(migration, (seq, dir.clone()));
    Ok(dir)
}

/// The host's ephemeral cells' directory, for a peer: `FAILED_PRECONDITION` if it keeps none.
fn host(daemon: &Daemon) -> Result<Arc<ephemeral_host::Host>, Status> {
    ephemeral_host::host_on(&daemon.host)
        .map_err(|_| Status::failed_precondition("no ephemeral cells here (CLADEFSD_EPHEMERAL)"))
}

/// The journal's failure, for a peer.
fn journal(err: anyhow::Error) -> Status {
    status("the journal", err)
}

/// A cell a migration is taking here, held while one request of its migrations is served, so
/// that each sees the journal entry and staging directory as the one before left them (board
/// 5732). Also acquired by `cells::delete_alone` (before `hold_alone`) to serialize ephemeral
/// deletion and retirement against `target::prepare` for the same child ID (review 331
/// #1953/#1957).
pub(crate) struct Taking {
    daemon: Arc<Daemon>,
    child: CellId,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// Holds `child` ([`Taking`]), once no other request of its migrations is served.
pub(crate) async fn taking(daemon: &Arc<Daemon>, child: CellId) -> Taking {
    let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
    Taking { daemon: Arc::clone(daemon), child, held: Some(lock.lock_owned().await) }
}

/// Like [`taking`], aborting promptly with `ECONNABORTED` when the RPC caller disconnects
/// (`cladefs_core::caller::until_gone`) and cleaning up the per-cell map entry on cancellation
/// (board 16427, review 765).
pub(crate) async fn taking_cancelable(
    daemon: &Arc<Daemon>,
    child: CellId,
) -> Result<Taking, Errno> {
    // Declare `guard` before `lock` so `lock` (and its `lock_owned` future) drops before
    // `Taking::drop` checks `Arc::strong_count == 1` on cancellation.
    let mut guard = Taking { daemon: Arc::clone(daemon), child, held: None };
    let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
    let held =
        cladefs_core::caller::until_gone(lock.lock_owned()).await.ok_or(Errno::ECONNABORTED)?;
    guard.held = Some(held);
    Ok(guard)
}

/// Holds `child` ([`Taking`]) unless `daemon` is draining or begins draining while waiting
/// (board 15769): cleans up the per-cell lock entry on early exit or cancellation.
pub(super) async fn taking_unless_draining(daemon: &Arc<Daemon>, child: CellId) -> Option<Taking> {
    if crate::drain::draining(daemon) {
        return None;
    }
    // Declare `guard` before `lock` so `lock` (and its `lock_owned` future) drops before
    // `Taking::drop` checks `Arc::strong_count == 1` on early exit or cancellation.
    let mut guard = Taking { daemon: Arc::clone(daemon), child, held: None };
    let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
    tokio::select! {
        biased;
        () = crate::drain::started(daemon) => None,
        held = lock.lock_owned() => {
            if crate::drain::draining(daemon) {
                drop(held);
                return None;
            }
            guard.held = Some(held);
            Some(guard)
        }
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        self.held = None;
        // Its lock gone unless another request holds it, or waits for it.
        let mut taking = self.daemon.migrations.taking.lock().unwrap();
        if taking.get(&self.child).is_some_and(|lock| Arc::strong_count(lock) == 1) {
            taking.remove(&self.child);
        }
    }
}

/// Checks `migration`'s receiving entry under an already-held [`Taking`] lock, refusing a
/// stale entry prepared by an earlier daemon instance (review 466 #2958).
async fn receiving_held(
    daemon: &Arc<Daemon>,
    host: &Arc<ephemeral_host::Host>,
    migration: u64,
) -> Result<Option<Entry>, Status> {
    // As the request served before this one left it.
    let Some(entry) = host.receiving(migration).await.map_err(journal)? else {
        return Ok(None);
    };
    if !daemon.migrations.prepared.lock().unwrap().contains_key(&migration) {
        log::warn!("cladefsd: migration {migration:x} prepared by a daemon before: given up");
        refuse(
            daemon,
            host,
            &entry,
            Errno::EAGAIN,
            "migration prepared by an earlier daemon instance",
        )
        .await?;
        return Ok(None);
    }
    Ok(Some(entry))
}

/// The entry of the cell migration `migration` is taking here, held ([`Taking`]), if one is.
/// One a daemon before this one prepared it gives up (`prepared`), its start having failed
/// to, its disk failing.
async fn held(
    daemon: &Arc<Daemon>,
    host: &Arc<ephemeral_host::Host>,
    migration: u64,
) -> Result<Option<(Taking, Entry)>, Status> {
    let Some(entry) = host.receiving(migration).await.map_err(journal)? else {
        return Ok(None);
    };
    let taking = taking(daemon, entry.child).await;
    if daemon.migrations.is_retiring(entry.child) {
        return Err(Status::unavailable(format!(
            "retiring {}'s previous reference is still in flight",
            entry.child
        )));
    }
    let Some(entry) = receiving_held(daemon, host, migration).await? else {
        return Ok(None);
    };
    Ok(Some((taking, entry)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NotePurpose {
    FinishAccepted,
    Release,
}

/// Validate a retried acceptance under `taking(child)`. Preserve the
/// receiving state until the promotion transfer and durable note succeed.
/// - Returns `Ok(None)` if the cell departed, moved to another migration, or was already
///   promoted to bucket-backed on disk (`host_ephemeral == Ok(false)`).
/// - For [`NotePurpose::FinishAccepted`], returns `Err(Status::unavailable)` if the cell's
///   description is unreadable/missing/corrupt (review 358 #2115) or carries an unresolved
///   outgoing hand-over `MARKER` (review 357 #2109), deferring acknowledgement until the cell
///   is readable and onward ownership resolves.
/// - For [`NotePurpose::Release`], when the journal entry is already `migrating == None`
///   (`!from_receiving`), returns `Ok(None)` immediately without reading the cell description
///   or onward `MARKER` so the already-acknowledged source's `accepted/<migration>` record is
///   cleaned up immediately even when an onward marker or store is present or unreadable
///   (review 358 #2116, review 359 #2120); a still-`Receiving` entry still verifies metadata
///   and defers with `UNAVAILABLE` if it cannot be finalized safely.
async fn note_taken_held(
    daemon: &Daemon,
    host: &ephemeral_host::Host,
    child: CellId,
    migration: u64,
    purpose: NotePurpose,
) -> Result<Option<Entry>, Status> {
    let Some(entry) = host.entry(child).await.map_err(journal)? else {
        daemon.migrations.clear_verified_accepted(migration, child);
        return Ok(None);
    };
    let from_receiving = match entry.migrating {
        // For `Release` on an already-finalized `migrating == None` entry, the source
        // already received `Ok(true)` and retired: return `Ok(None)` immediately without
        // reading the cell description or onward `MARKER` (even if corrupt/unreadable) so
        // `release` cleans up `accepted/<migration>` instead of leaking it (review 358
        // #2116, review 359 #2120).
        None if purpose == NotePurpose::Release => return Ok(None),
        None => false,
        Some(Migrating::Receiving { id, .. }) if id == migration => true,
        Some(Migrating::Receiving { .. }) | Some(Migrating::HandedOver { .. }) => {
            daemon.migrations.clear_verified_accepted(migration, child);
            return Ok(None);
        }
    };
    // Check description kind and outgoing hand-over `MARKER` first so promoted/departed or
    // marked cells avoid scanning live segments unnecessarily.
    let path_for_check = entry.path.clone();
    let local_for_check = Arc::clone(daemon.host.local());
    enum EphemeralKind {
        Ephemeral { unmade: bool, cell: Option<CellId> },
        Promoted,
    }
    let has_outgoing_marker = super::marker_at(&entry.path)
        .await
        .map_err(|errno| status("checking outgoing hand-over marker", errno))?
        .is_some();
    let kind = host_fs::blocking_async(move || -> Result<EphemeralKind, Status> {
        match local_cell::host_ephemeral(&path_for_check) {
            Ok(true) => {
                // An unanswered outgoing `hand_over_on` leaves a durable `MARKER` on disk
                // even while `entry.migrating` is still `None`. Defer with `UNAVAILABLE` so
                // the original source does not retire while onward ownership (and any staged
                // `Head::promoting`) is unresolved (review 355 #2092, review 357 #2109).
                if has_outgoing_marker {
                    return Err(Status::unavailable(format!(
                        "cell {child} has an unresolved outgoing hand-over marker"
                    )));
                }
                let unmade = local_cell::unmade_host_on(&local_for_check, &path_for_check)
                    .map_err(|err| {
                        Status::unavailable(format!(
                            "checking cell {child} at {}: {err:#}",
                            path_for_check.display()
                        ))
                    })?;
                // Only a matching ID permits reuse. Otherwise verify the full entry.
                let cell = local_cell::host_cell(&path_for_check).ok();
                Ok(EphemeralKind::Ephemeral { unmade, cell })
            }
            Ok(false) => match local_cell::host_cell(&path_for_check) {
                Ok(id) if id == child => Ok(EphemeralKind::Promoted),
                Ok(other) => Err(Status::unavailable(format!(
                    "bucket-backed cell at {} is {other}, not {child}",
                    path_for_check.display()
                ))),
                Err(err) => Err(Status::unavailable(format!(
                    "reading promoted cell {child} id at {}: {err:#}",
                    path_for_check.display()
                ))),
            },
            Err(err) => Err(Status::unavailable(format!(
                "reading cell {child} description at {}: {err:#}",
                path_for_check.display()
            ))),
        }
    })
    .await?;
    match kind {
        EphemeralKind::Promoted => {
            daemon.migrations.clear_verified_accepted(migration, child);
            return Ok(None);
        }
        EphemeralKind::Ephemeral { unmade, cell } => {
            // Review 402 #2456: once this daemon has verified `(migration, child)` on disk
            // and finalized its journal entry, reuse that verification on subsequent
            // `finish_accepted` retries so large cells do not repeatedly re-scan every live
            // byte past the source's fixed RPC deadline.
            let reuse_verified = !from_receiving
                && purpose == NotePurpose::FinishAccepted
                && daemon.migrations.is_verified_accepted(migration, child)
                && !unmade
                && cell == Some(entry.child);
            if !reuse_verified {
                if !from_receiving && daemon.migrations.is_verified_accepted(migration, child) {
                    daemon.migrations.clear_verified_accepted(migration, child);
                }
                match host.verify_held(&entry).await {
                    Ok(None) => {}
                    Ok(Some(reason)) => {
                        return Err(Status::unavailable(format!(
                            "cell {child} at {} is not validly held: {reason}",
                            entry.path.display()
                        )));
                    }
                    Err(err) => {
                        return Err(Status::unavailable(format!(
                            "verifying cell {child} at {}: {err:#}",
                            entry.path.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(Some(entry))
}

/// Notes migration `migration` heard of now (board 5734, board 11653). Never revives a
/// migration already marked `Retiring` (review 333 #1979).
fn heard(daemon: &Daemon, migration: u64) {
    let mut heard = daemon.migrations.heard.lock().unwrap();
    if matches!(heard.get(&migration), Some(super::Heard::Retiring)) {
        return;
    }
    let seq = next_prep_seq(daemon);
    heard.insert(migration, super::Heard::Active { seq, at: Instant::now() });
}

/// Marks `migration` active when prepared (fresh or re-prepared) on this daemon.
fn heard_prepared(daemon: &Daemon, migration: u64) {
    let seq = next_prep_seq(daemon);
    daemon
        .migrations
        .heard
        .lock()
        .unwrap()
        .insert(migration, super::Heard::Active { seq, at: Instant::now() });
}

/// Marks `migration` committed to refusal/retirement under `heard` and clears its `prepared`
/// and cached `staging` handles so concurrent `renew`, `file`, and re-prepare requests cannot
/// revive it or reuse a forgotten staging footprint (review 330 #1955, review 333 #1979,
/// review 334 #1986).
fn mark_retiring(daemon: &Daemon, migration: u64) {
    daemon.migrations.prepared.lock().unwrap().remove(&migration);
    daemon.migrations.staging.lock().unwrap().remove(&migration);
    daemon.migrations.heard.lock().unwrap().insert(migration, super::Heard::Retiring);
}

/// Runs `work`, a request's, to its end however its asker goes: a request cancelled leaves
/// none of its steps half taken, each its bucket calls bounded.
pub(super) async fn to_the_end<T: Send + 'static>(
    daemon: &Daemon,
    work: impl std::future::Future<Output = Result<T, Status>> + Send + 'static,
) -> Result<T, Status> {
    let runtime = cladefs_core::bucket::bucket_runtime_on(&daemon.host)
        .map_err(|err| status("its runtime", err))?;
    let tracked = daemon.peers_work.track();
    // cladefs: in the call's trace context, the parent of its spans (board 8569), and tracked
    // in `peers_work` so SIGTERM drain waits for detached target migrations (board 5380,
    // review 460 #2922).
    let done = runtime
        .spawn(bucket_cell::trace::Parent::current().around(async move {
            let _tracked = tracked;
            work.await
        }))
        .await;
    done.unwrap_or_else(|err| Err(status("serving it", err)))
}

/// The directories ephemeral cells migrated to this host may go in: the managed disk pool's
/// cell roots (`[[disks]]`).
fn cells_roots(daemon: &Daemon) -> Result<Vec<PathBuf>, String> {
    let pool = daemon
        .disk_pool()
        .ok_or_else(|| "no managed disks configured for migrated cells".to_owned())?;
    let roots = pool.cell_roots();
    if roots.is_empty() {
        return Err("no managed disks configured for migrated cells".into());
    }
    Ok(roots)
}

/// The longest name of a migrated cell's directory, `NAME_MAX` less what its staging adds:
/// `.`, `.migrating-` and a migration's ID in hexadecimal.
const NAME_MOST: usize = 255 - 1 - ".migrating-".len() - 16;

/// The path in `root`, a directory of migrated cells, a peer's `to` names, if it names one:
/// a name directly in `root`, `root` as it resolves, then `/` and a name neither empty, nor
/// beginning with `.` (as `.`, `..` and every staging do), nor holding a `/` or a NUL, nor
/// longer than [`NAME_MOST`] (board 8447). A peer's paths are untrusted (AGENTS.md, Trust
/// boundaries): one relative, through `..`, deeper, of `root` by another path (a link to it),
/// or `root` itself, names none, which every use of `to` checks here, never by itself.
fn cell_path(root: &Path, to: &str) -> Option<PathBuf> {
    let name = to.strip_prefix(root.to_str()?)?.strip_prefix('/')?;
    valid_target_name(name).then(|| root.join(name))
}

pub(crate) fn valid_target_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains(['/', '\0'])
        && name.len() <= NAME_MOST
}

/// Checks `to` against any of the configured `CLADEFSD_EPHEMERAL_CELLS` JBOD roots.
pub(super) fn cell_path_in_roots(roots: &[PathBuf], to: &str) -> Option<PathBuf> {
    roots.iter().find_map(|root| cell_path(root, to))
}

/// A migration's prepare, decoded, its request checked once, where it enters (AGENTS.md, Trust
/// boundaries), before anything is noted, made or opened: the source's formats this host's
/// (board 8455), its bucket this host's (board 8443), and where its cell goes a new name in
/// the allowed directory (board 8447).
pub(crate) struct Prepare {
    migration: u64,
    child: CellId,
    origin: Origin,
    bucket: String,
    path: PathBuf,
    epoch: u64,
}

impl Prepare {
    /// `request` decoded: `FAILED_PRECONDITION` if its formats are not this host's, an older
    /// source's naming none among them, or its bucket is not this host's, or it requests a
    /// bucket-backed migration, or this host takes no ephemeral migrations; `INVALID_ARGUMENT`
    /// if its `to` names no allowed new cell path.
    pub(crate) async fn decode(
        daemon: &Daemon,
        request: MigratePrepareRequest,
    ) -> Result<Self, Status> {
        #[allow(deprecated)]
        let MigratePrepareRequest {
            migration,
            tenant,
            cell,
            parent_tenant,
            parent_cell,
            at,
            parent_epoch,
            bucket,
            to,
            epoch,
            formats: _,
            versions,
            bucket_backed,
            site,
            streaming_migrate_file,
        } = request;
        if bucket_backed {
            return Err(Status::failed_precondition(
                "MigratePrepare serves ephemeral cells only; move bucket-backed cells through \
                 the bucket: SyncCell on source, CreateCell + PlaceCell on target, PUT \
                 /snapshot/load, then DropCell on source",
            ));
        }
        if !streaming_migrate_file {
            return Err(Status::failed_precondition(format!(
                "migration {migration:x}: source does not support streaming MigrateFile \
                 (older build): refused"
            )));
        }
        crate::peers::check_site(&site).map_err(Status::invalid_argument)?;
        if site != crate::peers::site_on(daemon) {
            return Err(Status::failed_precondition(format!(
                "migration {migration:x}: source site {site:?} is not this host's: live \
                 migration is intra-site only"
            )));
        }
        crate::peers::check_migration_formats(migration, versions)?;
        // Never echoed: the host's bucket's URL is no peer's to learn (board 8437).
        if cladefs_core::host_cell::host_bucket_url_on(&daemon.host).as_deref()
            != Some(bucket.as_str())
        {
            return Err(Status::failed_precondition(format!(
                "migration {migration:x}: its bucket is not this host's"
            )));
        }
        if parent_cell == 0 {
            return Err(Status::invalid_argument(format!(
                "migration {migration:x}: ephemeral prepare names no parent cell"
            )));
        }
        let child = CellId { tenant, id: cell };
        let path = if to.is_empty() {
            // Reuse the already-chosen destination path on idempotent retries of `Prepare`
            // so a multi-disk `pick_disk()` never changes the path between retries.
            let existing = match ephemeral_host::host_on(&daemon.host) {
                Ok(host) => host
                    .entry(child)
                    .await
                    .map_err(|err| status("reading ephemeral host entry", err))?
                    .filter(|e| {
                        matches!(e.migrating, Some(Migrating::Receiving { id, .. }) if id == migration)
                    })
                    .map(|e| e.path),
                // Ephemeral host is not configured; fall through to normal target path
                // allocation (`take` will fail cleanly below).
                Err(_) => None,
            };
            if let Some(existing) = existing {
                existing
            } else {
                let pool = daemon.disk_pool().ok_or_else(|| {
                    Status::failed_precondition(
                        "no managed disks configured for incoming migrations",
                    )
                })?;
                host_fs::blocking_async(|| -> Result<PathBuf, Status> {
                    let disk = pool.pick_disk().map_err(|_| {
                        Status::resource_exhausted(format!(
                            "migration {migration:x}: no writable disk with spare space"
                        ))
                    })?;
                    crate::disks::DiskPool::ensure_tenant_dir(&disk, tenant).map_err(|errno| {
                        Status::internal(format!(
                            "migration {migration:x}: creating tenant dir: {errno}"
                        ))
                    })?;
                    Ok(crate::disks::DiskPool::cell_path(&disk, child))
                })
                .await?
            }
        } else {
            let roots = cells_roots(daemon).map_err(Status::failed_precondition)?;
            cell_path_in_roots(&roots, &to).ok_or_else(|| {
                let shown =
                    roots.iter().map(|r| r.display().to_string()).collect::<Vec<_>>().join(":");
                Status::invalid_argument(format!(
                    "migration {migration:x}: {to:?} is no new name in {shown}"
                ))
            })?
        };
        let parent = CellId { tenant: parent_tenant, id: parent_cell };
        let origin = Origin { parent, at, epoch: parent_epoch };
        Ok(Prepare { migration, child, origin, bucket, path, epoch })
    }
}

/// Prepares the migration `request` names: the cell noted, then its reference written here
/// before anything is taken, then its staging directory made. Returns this host's incarnation
/// and the token of its take of it. Asked again, it prepares again, each step as it did,
/// answering the same. An older migration of the cell it is taking, never accepted, it gives
/// up first; a migration older than the one it takes, by the cell's epoch, it refuses
/// (`ABORTED`, board 5732).
pub(crate) async fn prepare(
    daemon: &Arc<Daemon>,
    request: MigratePrepareRequest,
) -> Result<(u64, u64), Status> {
    let prepare = Prepare::decode(daemon, request).await?;
    to_the_end(daemon, take(Arc::clone(daemon), prepare)).await
}

async fn take(daemon: Arc<Daemon>, prepare: Prepare) -> Result<(u64, u64), Status> {
    let host = host(&daemon)?;
    let Prepare { migration, child, origin, bucket, path, epoch } = prepare;
    // The bucket its reference goes in, this host's, opened before anything is noted: a
    // failure after the note left an entry (board 8443).
    let opened = cladefs_core::host_cell::bucket_loaded_on(&daemon.host, &bucket)
        .await
        .map_err(|err| status("its bucket", err))?;
    let _taking = taking(&daemon, child).await;
    if daemon.migrations.is_retiring(child) {
        return Err(Status::unavailable(format!(
            "retiring {child}'s previous reference is still in flight"
        )));
    }
    if daemon.migrations.is_ref_tainted(child, origin, &bucket) {
        // Taint is permanent for this daemon incarnation (board 15836): return
        // `FailedPrecondition` (-> `ENOTSUP`, non-retryable by `unanswered()`) so source
        // `prepare` and callers fail fast and pick another host instead of livelocking on
        // `Unavailable` / `ENOTCONN` (board 13812).
        return Err(Status::failed_precondition(format!(
            "previous reference DELETE for {child} had an ambiguous outcome on this host"
        )));
    }
    if bucket_cell::buggify_fault!("migration::target_prepare_err", 0.10) {
        return Err(Status::unavailable("buggify: target prepare unavailable"));
    }
    // Its source has its answer: asked again, late.
    if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
        return Err(Status::already_exists(format!("migration {migration:x} accepted")));
    }
    // Another cell's migration going to the same path: the later rename would fail, or find
    // the other cell there.
    let entries = host.entries().await.map_err(journal)?;
    if let Some(other) = entries
        .iter()
        .find(|other| other.path == path && other.child != child && other.receiving().is_some())
    {
        return Err(Status::already_exists(format!(
            "{} is where a migration of cell {} goes",
            path.display(),
            other.child
        )));
    }
    let found = entries.into_iter().find(|found| found.child == child);
    let prepared = |id: &u64| daemon.migrations.prepared.lock().unwrap().contains_key(id);
    let mut superseded = None;
    let token = match found.as_ref().map(|found| (found, &found.migrating)) {
        None => None,
        // Asked again, its path another: no retry of it, which names what it named.
        Some((found, Some(Migrating::Receiving { id, .. })))
            if *id == migration && found.path != path =>
        {
            return Err(Status::failed_precondition(format!(
                "migration {migration:x} goes to {}",
                found.path.display()
            )));
        }
        Some((_, Some(Migrating::Receiving { id, token }))) if *id == migration && prepared(id) => {
            Some(*token)
        }
        // Prepared by a daemon before this one, whose staging it trusts not: taken afresh.
        Some((found, Some(Migrating::Receiving { id, .. }))) if *id == migration => {
            host.drop_moved(found).await.map_err(journal)?;
            None
        }
        Some((found, Some(Migrating::Receiving { id: older, .. }))) if found.epoch < epoch => {
            // If the older migration was already durably accepted on this host (e.g.
            // `host.accept` succeeded and `host.note(&taken)` failed before retry), never
            // supersede or delete its moved cell directory (board 15088): release our per-cell
            // lock so `finish_accepted` -> `noted_taken` can finish noting it taken without
            // self-deadlocking, then refuse the superseding prepare.
            if host.accepted(*older).await.map_err(journal)? {
                let older = *older;
                drop(_taking);
                finish_accepted(&daemon, &host, older).await?;
                return Err(Status::already_exists(format!(
                    "cell {child} is here (migration {older:x} accepted)"
                )));
            }
            log::info!("cladefsd: migration {older:x} of {child} superseded by {migration:x}");
            mark_retiring(&daemon, *older);
            let older_id = *older;
            let older_path = found.path.clone();
            let older_staged = staging(&older_path, older_id);
            // When `supersede` runs `retire` (different origin/bucket), `retire`'s background
            // worker finishes `forget` + `note_incoming_superseded` + `drop_staged` while
            // holding `RetiringChildGuard` BEFORE signaling completion, so neither a later
            // `take` failure nor a post-unlink `sync_dir` failure can strand waiters (review
            // 477 #3018, review 479 #3031, review 482 #3040). Only the same-origin shortcut
            // (`retired_now == false`) defers cleanup until `host.note` overwrites the entry.
            let retired_now = supersede(&daemon, &host, found, origin, &bucket).await?;
            if !retired_now {
                superseded = Some((older_id, older_path, older_staged));
            }
            None
        }
        Some((found, Some(Migrating::Receiving { id: newer, .. }))) => {
            return Err(Status::aborted(format!(
                "migration {migration:x} of {child}, of epoch {epoch}, is older than \
                 {newer:x}, of epoch {}",
                found.epoch
            )));
        }
        // Handed over from here, coming back before its letting go finished: finished first.
        Some((found, Some(Migrating::HandedOver { .. }))) => {
            super::let_go(&daemon, &host, found).await.map_err(|err| {
                Status::unavailable(format!("cell {child} is being let go here: {err}"))
            })?;
            None
        }
        // Noted, but held here no more: its letting go stopped part way, its disk failing
        // (board 5721). Only retire automatically once its directory is actually gone AND no
        // unreleased acceptance record still names `found.child` (review 339 #2020, review 394
        // #2393) so a preserved acceptance entry with a missing directory is never retired or
        // replaced before the source's retry is answered.
        Some((found, None))
            if !host_fs::aio::exists(&found.path).await.map_err(|err| {
                status(format_args!("a stat of {}", found.path.display()), err)
            })? && !host.has_accepted_for(found.child).await.map_err(journal)?
                && matches!(host.holds(found).await, Ok(false)) =>
        {
            log::info!("cladefsd: {child} noted here, held not: its entry retired");
            retire(&daemon, &host, found, RetireKind::Stale).await?;
            None
        }
        Some((_, None)) => return Err(Status::already_exists(format!("cell {child} is here"))),
    };
    // Re-check taint after any superseding/stale `retire` above: if that retirement suffered
    // an ambiguous retried DELETE on a shared `(child, origin.parent, origin.at, bucket)` key
    // (e.g. differing only in `origin.epoch`) and still returned `Ok(())`, refuse to reuse the
    // tainted bucket reference key (review 477 #3011).
    if daemon.migrations.is_ref_tainted(child, origin, &bucket) {
        // Taint is permanent for this daemon incarnation (board 15836): return
        // `FailedPrecondition` (-> `ENOTSUP`, non-retryable by `unanswered()`) so source
        // `prepare` and callers fail fast and pick another host instead of livelocking on
        // `Unavailable` / `ENOTCONN` (board 13812).
        return Err(Status::failed_precondition(format!(
            "previous reference DELETE for {child} had an ambiguous outcome on this host"
        )));
    }
    // Reserve `child` across the managed disk pool and check every managed disk (in addition
    // to `path`) so a replacement migration cannot be prepared on another disk while an
    // existing or partially deleted (`store.deleted`) directory for `child` still exists on
    // this host (review 337 #2005).
    let _pool_reserved = if token.is_none()
        && let Some(pool) = daemon.disk_pool()
    {
        daemon.yield_wal_drainer(child).await;
        Some(pool.reserve_cell(child).map_err(|_| {
            Status::already_exists(format!("cell {child} is being created on this host"))
        })?)
    } else {
        None
    };
    if token.is_none()
        && let Some(pool) = daemon.disk_pool()
        && let Some(existing) = host_fs::blocking_async(|| pool.find_cell(child))
            .await
            .map_err(|errno| status(format_args!("finding existing cell {child}"), errno))?
    {
        return Err(Status::already_exists(format!("{} is there", existing.display())));
    }
    // Anything there, a link to nowhere among them, which the rename would replace.
    if token.is_none()
        && match host_fs::aio::symlink_metadata(&path).await {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(status(format_args!("a stat of {}", path.display()), err));
            }
        }
    {
        return Err(Status::already_exists(format!("{} is there", path.display())));
    }
    let token =
        token.unwrap_or_else(|| node_local::sim_random_u64().unwrap_or_else(rand::random) | 1);
    let migrating = Some(Migrating::Receiving { id: migration, token });
    let entry = Entry { child, origin, path, bucket, epoch, migrating };
    host.note(&entry).await.map_err(|err| status("noting the cell", err))?;
    heard_prepared(&daemon, migration);
    // The older migration's files dropped once no entry names it: dropped part way, a staging
    // an entry names is one a retry of its migration may take for whole (board 5721).
    if let Some((older_id, _older_path, older)) = superseded {
        forget(&daemon, older_id);
        daemon.migrations.note_incoming_superseded(child, older_id);
        if let Err(err) = drop_staged(daemon.host.local(), &older).await {
            log::warn!("cladefsd: dropping {}, superseded: {err}", older.display());
        }
    }
    // Record `migration` as the active/latest incoming operation as soon as its `Receiving`
    // journal entry is durable so any failure during bucket referral or staging creation
    // publishes this migration's failure rather than being masked by an older outcome
    // (review 354 #2087).
    daemon.migrations.note_incoming_preparing(migration, child);
    let incarnation = host.incarnation();
    let referring = bucket_cell::lifecycle::refer_ephemeral(&*opened, origin, incarnation, child);
    let failed = match tokio::time::timeout(BUCKET_BOUND, referring).await {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(status("its reference", err)),
        // Timed out: the failure said, as the others are.
        Err(_) => Some(Status::unavailable(format!("referring to {origin:?} timed out"))),
    };
    if let Some(failed) = failed {
        // Referred or not: given up, its reference retired, or, that timing out too, left to
        // the reaping of migrations idle too long.
        refuse(&daemon, &host, &entry, Errno::EAGAIN, failed.message()).await?;
        return Err(failed);
    }
    // Staged afresh but by this daemon: what a daemon before it staged, it may have lost part
    // of, unsynced, at its host's restart (board 5721).
    // Failing, given up, its entry and reference with it: kept, the migration waited for its
    // reaping (board 8443).
    let staged = staging(&entry.path, migration);
    let already_prepared = prepared(&migration);
    let staging = async {
        if !already_prepared {
            drop_staged(daemon.host.local(), &staged).await?;
        }
        // In the directory of migrated cells, there already: no directory above it made.
        match host_fs::aio::create_dir(&staged).await {
            Ok(()) => Ok(()),
            Err(err)
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    && host_fs::aio::is_dir(&staged).await? =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
    .await;
    if let Err(err) = staging {
        refuse(&daemon, &host, &entry, Errno::EIO, &format!("staging failed: {err}")).await?;
        return Err(status("staging", err));
    }
    let seq = next_prep_seq(&daemon);
    daemon.migrations.prepared.lock().unwrap().insert(migration, seq);
    log::info!(
        "cladefsd: migration {migration:x} of {child} prepared, to {}",
        entry.path.display()
    );
    Ok((incarnation, token))
}

/// Gives up the older migration of `found`, never accepted, for one of `origin` in `bucket`:
/// its cell, if taken into place, and its reference, unless the newer one's is the same;
/// returns `true` when `retire` ran and durably removed `found`'s journal entry (so the caller
/// must publish supersession and drop staging immediately, review 477 #3018), or `false` when
/// the same-origin shortcut kept `found`'s entry until `host.note` overwrites it.
async fn supersede(
    daemon: &Arc<Daemon>,
    host: &Arc<ephemeral_host::Host>,
    found: &Entry,
    origin: Origin,
    bucket: &str,
) -> Result<bool, Status> {
    host.drop_moved(found).await.map_err(journal)?;
    if (found.origin, found.bucket.as_str()) != (origin, bucket) {
        retire(daemon, host, found, RetireKind::Supersede).await?;
        return Ok(true);
    }
    Ok(false)
}

/// Why [`retire`] is retiring `entry`, determining what detached background completion must
/// publish if the RPC caller timed out at [`BUCKET_BOUND`] (review 473 #2987).
#[derive(Clone, Copy)]
enum RetireKind {
    Refuse,
    Supersede,
    Stale,
}

/// RAII guard clearing `retiring_children` once a background `host.retire` and any detached
/// cleanup finish (board 15836, review 473 #2986).
struct RetiringChildGuard {
    daemon: Arc<Daemon>,
    child: CellId,
}

impl Drop for RetiringChildGuard {
    fn drop(&mut self) {
        self.daemon.migrations.retiring_children.lock().unwrap().remove(&self.child);
    }
}

/// Retires `entry`'s reference, then the entry, waiting up to [`BUCKET_BOUND`] for the RPC
/// caller: if `BUCKET_BOUND` expires while the bucket `DELETE` is still in flight, returns
/// `UNAVAILABLE` promptly while keeping the `host.retire` task running in the background and
/// fencing `entry.child` in `retiring_children` until the DELETE and any detached cleanup
/// complete (board 15836, review 467 #2965, review 473 #2985-#2987).
///
/// If `host.retire` fails ambiguously (or is interrupted by daemon drain),
/// `(child, origin.parent, origin.at, bucket)` (matching `layout::ephemeral_reference`, which
/// omits `origin.epoch`) is permanently marked in `tainted_refs` so this daemon refuses to
/// reuse that bucket reference key on any subsequent `Prepare` while still allowing journal
/// cleanup.
async fn retire(
    daemon: &Arc<Daemon>,
    host: &Arc<ephemeral_host::Host>,
    entry: &Entry,
    kind: RetireKind,
) -> Result<(), Status> {
    let child = entry.child;
    let ref_key = (child, entry.origin.parent, entry.origin.at, entry.bucket.clone());
    {
        let mut retiring = daemon.migrations.retiring_children.lock().unwrap();
        if !retiring.insert(child) {
            return Err(Status::unavailable(format!(
                "retiring {child}'s previous reference is still in flight"
            )));
        }
    }
    let guard = RetiringChildGuard { daemon: Arc::clone(daemon), child };
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let daemon_bg = Arc::clone(daemon);
    let host_bg = Arc::clone(host);
    let entry_bg = entry.clone();
    let _bg = daemon.spawn(async move {
        // Track per-attempt remote DELETE ambiguity separately from local journal cleanup:
        // - Any failed/retried remote DELETE (even if a later retry returns `Ok(())`) or
        //   daemon drain interrupting remote DELETE permanently taints `ref_key` (review 477
        //   #3011).
        // - A clean first-attempt remote DELETE followed by a local journal error does NOT
        //   taint `ref_key`, allowing local cleanup to be retried after disk recovery (review
        //   477 #3017).
        let ambiguous = std::sync::atomic::AtomicBool::new(false);
        let remote = tokio::select! {
            biased;
            () = crate::drain::started(&daemon_bg) => {
                daemon_bg.migrations.tainted_refs.lock().unwrap().insert(ref_key);
                return;
            }
            res = host_bg.retire_reference_tracked(&entry_bg, &ambiguous) => res,
        };
        if remote.is_err() || ambiguous.load(std::sync::atomic::Ordering::Acquire) {
            daemon_bg.migrations.tainted_refs.lock().unwrap().insert(ref_key);
        }
        let remote_ok = remote.is_ok();
        let retired = match remote {
            Ok(()) => host_bg.forget(entry_bg.child).await,
            Err(err) => Err(err),
        };
        let entry_gone = retired.is_ok()
            || (remote_ok && matches!(host_bg.entry(entry_bg.child).await, Ok(None)));
        // For `RetireKind::Supersede`, complete supersession bookkeeping and drop staging
        // BEFORE signaling `tx.send` (while still holding `guard`) whenever the old journal
        // entry is confirmed absent—even if `sync_dir` failed after unlink—eliminating any
        // handoff race between the worker and `Prepare` (review 482 #3040).
        let superseded_cleaned = entry_gone
            && matches!(kind, RetireKind::Supersede)
            && if let Some((migration, _)) = entry_bg.receiving() {
                forget(&daemon_bg, migration);
                daemon_bg.migrations.note_incoming_superseded(child, migration);
                let staged = staging(&entry_bg.path, migration);
                if let Err(err) = drop_staged(daemon_bg.host.local(), &staged).await {
                    log::warn!("cladefsd: dropping {}, superseded: {err}", staged.display());
                }
                true
            } else {
                false
            };
        // Transfer the fence with the result. The caller can finish and
        // another Prepare can run before this worker gets another turn
        // (boards 17891, 16842). A timed-out caller leaves us the fence
        // until detached cleanup finishes (review 473 #2986).
        #[cfg(test)]
        drop(daemon_bg.migrations.before_retire_reply.lock().await);
        let Err((_, _guard)) = tx.send((retired, guard)) else {
            #[cfg(test)]
            drop(daemon_bg.migrations.after_retire_reply.lock().await);
            return;
        };
        if entry_gone
            && !superseded_cleaned
            && let Some((migration, _)) = entry_bg.receiving()
        {
            // The caller already timed out before a non-superseding retirement completed and
            // the journal entry is gone: clean up the orphaned staging directory while still
            // holding `_guard` (review 473 #2986, review 479 #3031).
            let staged = staging(&entry_bg.path, migration);
            // Discard scratch files after the operation. They are never published.
            let _ = drop_staged(daemon_bg.host.local(), &staged).await;
        }
    });
    let (retired, _guard) = match tokio::time::timeout(BUCKET_BOUND, &mut rx).await {
        Ok(result) => result.map_err(|_| {
            Status::unavailable(format!(
                "retiring {child}'s reference was interrupted by daemon drain"
            ))
        })?,
        // A reply can arrive between polling the receiver and the timer.
        // Close the receiver and report the timeout only if no reply won the race.
        Err(_) => {
            rx.close();
            rx.try_recv().map_err(|_| {
                Status::unavailable(format!("retiring {child}'s reference timed out"))
            })?
        }
    };
    retired.map_err(|err| status("retiring its reference", err))
}

/// Streams chunks from a client-streaming `MigrateFile` RPC into their migration's staging
/// directory (hotbed question 710). Reads each chunk outside `taking` so a slow/stalled sender
/// never deadlocks `MigrateAbort`, `MigrateHandOver`, or `reap`, while running every chunk's
/// disk write through [`file`] (`taking` + `to_the_end`).
pub(crate) async fn file_stream(
    daemon: &Arc<Daemon>,
    mut stream: tonic::Streaming<MigrateFileRequest>,
) -> Result<(), Status> {
    let mut first_migration: Option<u64> = None;
    while let Some(request) = stream.message().await? {
        match first_migration {
            Some(expected) if expected != request.migration => {
                return Err(Status::invalid_argument(format!(
                    "MigrateFile stream changed migration from {expected:x} to {:x}",
                    request.migration
                )));
            }
            None => first_migration = Some(request.migration),
            Some(_) => {}
        }
        file(daemon, request).await?;
    }
    if first_migration.is_none() {
        return Err(Status::invalid_argument("empty MigrateFile stream"));
    }
    Ok(())
}

/// Writes the piece of a file `request` carries into its migration's staging directory. It
/// waits its turn for the cell as its asker does, a request given up on before its turn holding
/// nothing, its piece let go of (Codex's review, hotbed review 86: waiting detached, a peer's
/// requests given up on piled up behind a stalled write, their pieces with them); its turn
/// come, it runs to its end however its asker goes, holding the cell until written: its source
/// giving up on it at its bound (board 8577) dropped the request, and the cell's hold, while
/// its write went on off the runtime, the next request, a hand-over's last copy of the file
/// among them, overtaking it (hotbed review 83).
pub(crate) async fn file(daemon: &Arc<Daemon>, request: MigrateFileRequest) -> Result<(), Status> {
    if wedged(daemon) {
        std::future::pending::<()>().await;
    }
    let migration = request.migration;
    let Ok(host) = ephemeral_host::host_on(&daemon.host) else {
        return Err(Status::not_found(format!("no migration {migration:x}")));
    };
    let Some(entry) = host.receiving(migration).await.map_err(journal)? else {
        return Err(Status::not_found(format!("no migration {migration:x}")));
    };
    // Only the cell-lock wait is cancellable; once `taking` is held, both stale-entry
    // retirement (`refuse` -> bucket reference DELETE) and the disk write run to completion
    // inside `to_the_end` while owning `taking` and `peers_work` (review 466 #2958).
    let taking = taking(daemon, entry.child).await;
    if daemon.migrations.is_retiring(entry.child) {
        return Err(Status::unavailable(format!(
            "retiring {}'s previous reference is still in flight",
            entry.child
        )));
    }
    let daemon_moved = Arc::clone(daemon);
    to_the_end(daemon, async move {
        let Some(entry) = receiving_held(&daemon_moved, &host, migration).await? else {
            drop(taking);
            return Err(Status::not_found(format!("no migration {migration:x}")));
        };
        write_held_path(daemon_moved, taking, entry.path, request).await
    })
    .await
}

/// Writes the piece of a file `request` carries into the staging directory for `path`, its
/// cell held, `_taking`, until written.
async fn write_held_path(
    daemon: Arc<Daemon>,
    _taking: Taking,
    path: PathBuf,
    request: MigrateFileRequest,
) -> Result<(), Status> {
    let migration = request.migration;
    heard(&daemon, migration);
    let staged = staging(&path, migration);
    // Dropped, as the migration was given up as this request came: not made again.
    let staged_there = host_fs::aio::is_dir(&staged)
        .await
        .map_err(|err| status(format_args!("a stat of {}", staged.display()), err))?;
    if !staged_there {
        return Err(Status::not_found(format!("migration {migration:x} given up")));
    }
    let written = crate::run::off_the_runtime(move || {
        let dir = staging_dir(&daemon, migration, &staged).map_err(|err| status("staging", err))?;
        write(&dir, request)
    });
    written.await.map_err(|err| status("writing", err))?
}

/// Whether this target is wedged, taking a file's piece and never answering, as a stalled disk
/// or a lock leaves its handler (failpoint `migration::file_unanswered`): its source's bound
/// ends the wait (board 8577's tests).
fn wedged(_daemon: &Daemon) -> bool {
    #[cfg(madsim)]
    if *_daemon.migrations.fault.lock().unwrap() == Some(TargetFault::FileUnanswered) {
        return true;
    }
    fail::fail_point!("migration::file_unanswered", |_| true);
    false
}

/// Maximum length of a single data file (segment or extent) accepted during migration
/// (board 9316).
const MAX_DATA_FILE_BYTES: u64 = 1 << 30;

/// Maximum length of a metadata file (`store`, `start`, markers) accepted by `target::write`
/// (board 9316; `hand_over` and `local_cell` further enforce `DESCRIPTION_MOST` = 64 KiB).
const MAX_METADATA_FILE_BYTES: u64 = 1 << 20;

/// Maximum total bytes staged by a single migration (board 9316).
const MAX_MIGRATION_BYTES: u64 = 64 << 30;

/// Per-file length limit for `path` in a migration staging directory, by its format role
/// (board 9316).
pub(super) fn max_file_len(path: &str) -> u64 {
    if path == "local-checkpoint" {
        local_cell::MAX_LOCAL_CHECKPOINT_BYTES
    } else if path.starts_with("logs/") {
        local_cell::MAX_LOG_BYTES
    } else if path == local_cell::DESCRIPTION
        || path == "start"
        || path == "unmade"
        // Written by builds before shared volumes went (board 14527), which none reads.
        || path == "attached-bases"
        || path == "ancestry"
        || path.starts_with("public-")
    {
        MAX_METADATA_FILE_BYTES
    } else {
        MAX_DATA_FILE_BYTES
    }
}

/// Validates the path, offset/length bounds, and hole ranges of a `MigrateFileRequest` before
/// touching disk (AGENTS.md, Trust boundaries). Returns `Ok(Some(dir))` for directory entries
/// and `Ok(None)` for regular files.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn validate_file_request<'a>(
    staged: &Path,
    request: &'a MigrateFileRequest,
) -> Result<Option<&'a str>, Status> {
    let MigrateFileRequest { path, offset, bytes, len, holes, .. } = request;
    if path
        .split('/')
        .next()
        .is_some_and(|first| [MARKER, MARKER_STAGED, "store.deleted"].contains(&first))
    {
        return Err(Status::invalid_argument(format!(
            "{path:?} uses a reserved daemon control name"
        )));
    }
    // A directory, empty or not, its path ending with `/`.
    let left = || Status::invalid_argument(format!("{path:?} leaves the cell"));
    if let Some(dir) = path.strip_suffix('/') {
        within(staged, dir).ok_or_else(left)?;
        if *offset != 0 || *len != 0 || !bytes.is_empty() || !holes.is_empty() {
            return Err(Status::invalid_argument(format!("{path:?}: directory has file data")));
        }
        return Ok(Some(dir));
    }
    within(staged, path).ok_or_else(left)?;
    let limit = max_file_len(path);
    // Direct writes, including the last byte of a sparse file, round up to DIRECT_BLOCK.
    let end = offset.checked_add(bytes.len() as u64);
    let valid_len = *len <= limit
        && len
            .checked_next_multiple_of(bucket_cell::direct::DIRECT_BLOCK)
            .is_some_and(|end| end <= i64::MAX as u64);
    if !valid_len || bytes.len() > PIECE || end.is_none_or(|end| end > *len) {
        return Err(Status::invalid_argument(format!(
            "{path:?}: offset {offset} or len {len} out of range (limit {limit})"
        )));
    }
    if holes.len() > HOLES_MOST {
        return Err(Status::invalid_argument(format!("{path:?}: too many holes")));
    }
    // Validate the whole list before making directories, changing bytes, or punching a hole.
    for hole in holes {
        if hole.len == 0 || hole.offset.checked_add(hole.len).is_none_or(|end| end > *len) {
            return Err(Status::invalid_argument(format!(
                "{path:?}: hole at {} of length {} outside {len} bytes or empty",
                hole.offset, hole.len
            )));
        }
    }
    Ok(None)
}

/// Writes the piece of a file `request` carries into `staging`, its migration's staging
/// directory: what it adds to the disk admitted by the disk governor first (board 8451),
/// `RESOURCE_EXHAUSTED` if it has no room, and counted in the directory's footprint as it is
/// written: its bytes, and the length it gives the file, holes and all. Refuses per-file and
/// total lengths past their protocol bounds where they enter (board 9316).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn write(
    staging: &local_cell::HostDir,
    request: MigrateFileRequest,
) -> Result<(), Status> {
    use local_cell::{Dir as _, File as _};
    fail::fail_point!("migration::writing");
    let staged = staging.path();
    if let Some(dir) = validate_file_request(staged, &request)? {
        return made_dirs(staging, dir).map_err(|err| status(&request.path, err));
    }
    let MigrateFileRequest { migration, path, offset, bytes, len, holes } = request;
    let failed = |err: std::io::Error| status(&path, err);
    if let Some((dir, _)) = path.rsplit_once('/') {
        made_dirs(staging, dir).map_err(failed)?;
    }
    // The file staged so far, if any: a file not there yet is made once admitted.
    let file = match staging.open(&path, false) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        opened => Some(opened.map_err(failed)?),
    };
    let size = file.as_ref().map_or(Ok(0), |file| file.size()).map_err(failed)?;
    // Staged longer than `len` (e.g. a direct write's `set_len` failed on its last unaligned
    // block, or a delayed EOF piece from a timed-out send extended the file past the retry's
    // length): truncate in place rather than unlinking so any already-acknowledged prefix
    // `0..offset` of the active retry stays intact (board 16186, board 16208).
    if let Some(existing) = file.as_ref()
        && size > len
    {
        existing.truncate(len).map_err(failed)?;
    }
    // Account for both tail growth past `size` and newly written interior blocks in reopened
    // or hole-punched sparse segments whose `FileLen::len < FileLen::size` (review 705 #4377).
    let grows = match file.as_ref() {
        Some(existing) => existing.write_charge(offset, bytes.len() as u64, len),
        None => len,
    };
    if staging
        .footprint()
        .bytes()
        .checked_add(grows)
        .is_none_or(|total| total > MAX_MIGRATION_BYTES)
    {
        return Err(Status::invalid_argument(format!(
            "{path:?}: total staged bytes past limit {MAX_MIGRATION_BYTES}"
        )));
    }
    let admitted = staging.footprint().admit(bytes.len() as u64, grows);
    let _pledge = admitted.map_err(|full| {
        Status::resource_exhausted(format!(
            "migration {migration:x}: {path:?}: no room on the disk: {full}"
        ))
    })?;
    let file = match file {
        Some(file) => file,
        None => staging.create(&path, false).map_err(failed)?,
    };
    if !bytes.is_empty() {
        file.write_at(&bytes, offset).map_err(failed)?;
        count(&COUNTS.taken_bytes, bytes.len() as u64);
    }
    // Its length, past its last data a hole, which its holes' punching gives back.
    if let Some(last) = len.checked_sub(1)
        && len > file.size().map_err(failed)?
    {
        file.write_at(&[0], last).map_err(failed)?;
    }
    for Range { offset, len } in holes {
        file.punch(offset, len).map_err(failed)?;
    }
    Ok(())
}

/// cladefs: makes the directory `dir` of `staging` and those it is in, those there already
/// left as they are, each counted in its footprint as it is made.
fn made_dirs(staging: &local_cell::HostDir, dir: &str) -> std::io::Result<()> {
    use local_cell::Dir as _;
    let mut at = String::new();
    for name in dir.split('/') {
        if !at.is_empty() {
            at.push('/');
        }
        at.push_str(name);
        match staging.create_dir(&at) {
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            made => made?,
        }
    }
    Ok(())
}

/// Takes the migration `request` names over, or refuses it, as the module's docs say.
pub(crate) async fn hand_over(
    daemon: &Arc<Daemon>,
    request: MigrateHandOverRequest,
) -> Result<bool, Status> {
    to_the_end(daemon, take_over(Arc::clone(daemon), request)).await
}

async fn take_over(daemon: Arc<Daemon>, request: MigrateHandOverRequest) -> Result<bool, Status> {
    #[allow(deprecated)]
    let MigrateHandOverRequest {
        migration,
        incarnation,
        files,
        token,
        placement_token,
        bucket_backed,
    } = request;
    if bucket_backed {
        return Err(Status::failed_precondition(
            "MigrateHandOver serves ephemeral cells only; move bucket-backed cells through the \
             bucket: SyncCell on source, CreateCell + PlaceCell on target, PUT /snapshot/load, \
             then DropCell on source",
        ));
    }
    if placement_token.is_some() {
        return Err(Status::invalid_argument(
            "placement_token is not supported; MigrateHandOver serves ephemeral cells only",
        ));
    }
    let host = ephemeral_host::host_on(&daemon.host).map_err(|_| {
        Status::failed_precondition("ephemeral migrations require CLADEFSD_EPHEMERAL")
    })?;
    // Asked of another incarnation of this host's, which alone knows the migration: this one,
    // its disk lost since, can say neither yes nor no (spec_models::ephemeral).
    if incarnation != host.incarnation() {
        return Err(Status::failed_precondition(format!(
            "migration {migration:x} asked of incarnation {incarnation:x}, this host's {:x}",
            host.incarnation()
        )));
    }
    if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
        finish_accepted(&daemon, &host, migration).await?;
        return Ok(true);
    }
    let Some((_taking, entry)) = held(&daemon, &host, migration).await? else {
        // An overlapping hand-over may have durably accepted the cell and cleared `Receiving`
        // while we waited for the per-cell lock: recheck durable acceptance so we never reply
        // `false` (refused) after acceptance (review 273 #1512).
        if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
            finish_accepted(&daemon, &host, migration).await?;
            return Ok(true);
        }
        log::warn!("cladefsd: refusing migration {migration:x}: not taking it");
        return Ok(false);
    };
    heard(&daemon, migration);
    // Serialize target directory rename, bucket reference, durable acceptance, and cleanup
    // against control mutations (`DropCell`, `DeleteCell`, `PlaceCell`, `Open`, `Promote`) on
    // the same managed path (review 323 #1893). Lock order: `taking` -> `cells::hold_cell_alone`.
    let _cell_hold = crate::cells::hold_cell_alone(&daemon, &entry.path)
        .await
        .map_err(|errno| status("holding the cell directory", errno))?;
    let staged = staging(&entry.path, migration);
    // Taken into place before, what followed failing: what is left of taking it, as asking
    // again finishes it (board 5721). A failure reading it says neither: answered so, asked
    // again later. Its files read whole for their CRCs off the runtime's workers, as all of
    // the hand-over's disk work is (board 5378).
    let staged_there = host_fs::aio::exists(&staged)
        .await
        .map_err(|err| status("a stat of the cell staged", err))?;
    let moved_before = !staged_there
        && host_fs::aio::exists(&entry.path)
            .await
            .map_err(|err| status("a stat of the cell taken", err))?;
    let mut lacking = match entry.receiving() {
        Some((_, taken)) if taken != token => {
            Some(format!("it names token {token:x}, of another take of it"))
        }
        // Review 397 #2427, review 400 #2445, review 402 #2454: a pre-acceptance retry
        // after rename must verify both that every listed file matches its length/CRC
        // (`lacking`) AND that no file on disk was omitted from `files` (`extra_files`,
        // matching `!moved_before`'s `prune_extra_files`), before full keyed
        // verification below.
        _ if moved_before => match lacking(&entry.path, &files).await {
            Some(lacking) => Some(lacking),
            None => extra_files(&entry.path, &files)
                .await
                .map_err(|err| status("checking moved files", err))?,
        },
        _ => match lacking(&staged, &files).await {
            Some(lacking) => Some(lacking),
            // Remove any staged segments reaped on the source after an earlier round
            // (board 5376), plus any unlisted control files, BEFORE validating the
            // staged cell so a manifest omitting a required file (e.g.
            // `local-checkpoint` or a live segment) cannot pass validation and be
            // renamed into place gutted (board 8455, board 15294, review 273 #1511).
            // Transient prune I/O errors return a retryable error preserving staging
            // rather than refusing and discarding the transfer (review 273 #1516).
            None => {
                prune_extra_files(&staged, &files)
                    .await
                    .map_err(|err| status("pruning staged files", err))?;
                None
            }
        },
    };
    if lacking.is_none() {
        let verify_path = if moved_before { &entry.path } else { &staged };
        lacking = ephemeral_host::verify_dir_on(&daemon.host, verify_path, &entry)
            .await
            .map_err(|err| status("verifying the cell", err))?;
    }
    if let Some(lacking) = lacking {
        log::warn!("cladefsd: refusing migration {migration:x}: {lacking}");
        mark_retiring(&daemon, migration);
        refuse(&daemon, &host, &entry, Errno::EAGAIN, &format!("hand-over refused: {lacking}"))
            .await?;
        return Ok(false);
    }
    let into_for_move = entry.path.clone();
    // Its staging directory closed before it goes into place, its footprint the cell's.
    // Rename precedes `host.accept` without writing a target-side `migrating` file because
    // prior builds' post-accept recovery (`retire_if_stale` / `noted_taken`) neither removes
    // target markers nor renames `staged` (and retires accepted cells absent from `entry.path`,
    // review 319 #1849); under normal `CLADEFSD_EPHEMERAL` config prior builds clean up
    // unaccepted `Receiving` directories via `retire_stale -> drop_moved` at boot before
    // serving, while this build also refuses open/promote/delete/place without a non-migrating
    // journal entry (board 15089, review 323 #1893-#1895).
    daemon.migrations.staging.lock().unwrap().remove(&migration);
    async {
        if !moved_before {
            sync_tree(&staged).await?;
            host_fs::aio::rename(&staged, &into_for_move).await?;
        }
        host_fs::aio::sync_dir(into_for_move.parent().unwrap_or(Path::new("."))).await
    }
    .await
    .map_err(|err| status("taking the cell", err))?;
    cladefs_core::faults::crashpoint!("migration::renamed");
    // Its reference written again before it is accepted (`targetRefersFirst`): a restart since
    // its prepare may have retired it, its entry's removal failing after (board 5721).
    let bucket = cladefs_core::host_cell::bucket_loaded_on(&daemon.host, &entry.bucket)
        .await
        .map_err(|err| status("its bucket", err))?;
    let (origin, child) = (entry.origin, entry.child);
    let referring =
        bucket_cell::lifecycle::refer_ephemeral(&*bucket, origin, host.incarnation(), child);
    match tokio::time::timeout(BUCKET_BOUND, referring).await {
        Ok(referred) => referred.map_err(|err| status("its reference", err))?,
        Err(_) => {
            return Err(Status::unavailable(format!("referring to {origin:?} timed out")));
        }
    }
    fail::fail_point!("migration::accepting");
    finalize_accepted_held(&daemon, &host, migration, child, Acceptance::Verified(entry)).await?;
    Ok(true)
}

enum Acceptance {
    /// The just-verified directory was renamed under both holds. Do not
    /// scan all live segments again within the hand-over deadline.
    Verified(Entry),
    Retry(NotePurpose),
}

/// The sole transition from durable acceptance to a live cell. Caller
/// holds taking(child) throughout, including on refusal and release.
async fn finalize_accepted_held(
    daemon: &Daemon,
    host: &ephemeral_host::Host,
    migration: u64,
    child: CellId,
    acceptance: Acceptance,
) -> Result<(), Status> {
    // Redo the directory sync on retry before changing the journal.
    host.accept(migration, child).await.map_err(|err| status("remembering it accepted", err))?;
    // Never permit renew after acceptance, even when the next step fails.
    forget(daemon, migration);
    let entry = match acceptance {
        Acceptance::Verified(entry) => {
            fail::fail_point!("migration::noting_taken", |_| {
                Err(status("noting the cell", "failpoint migration::noting_taken"))
            });
            #[cfg(madsim)]
            if *daemon.migrations.fault.lock().unwrap() == Some(TargetFault::NotingTaken) {
                return Err(status("noting the cell", "injected failure"));
            }
            if bucket_cell::buggify_fault!("migration::noting_taken_err", 0.10) {
                return Err(status("noting the cell", "buggify: migration::noting_taken"));
            }
            entry
        }
        Acceptance::Retry(purpose) => {
            let Some(entry) = note_taken_held(daemon, host, child, migration, purpose).await?
            else {
                // Historical acceptance must never register a departed
                // cell or overwrite a newer cell-wide outcome.
                if purpose == NotePurpose::FinishAccepted {
                    daemon.migrations.note_incoming_accepted(migration, child, false, false);
                }
                return Ok(());
            };
            entry
        }
    };
    let from_receiving = entry.receiving().is_some();
    let transferred = host.take_accepted(entry).await.map_err(|err| {
        // Leave this acceptance for retry without aborting the rest of
        // an idle sweep on an immediate bucket failure or timeout.
        Status::unavailable(format!("taking accepted cell {child}: {err:#}"))
    })?;
    complete_accepted(daemon, migration, transferred, from_receiving);
    Ok(())
}

fn complete_accepted(
    daemon: &Daemon,
    migration: u64,
    transferred: ephemeral_host::PromotionTransferred,
    from_receiving: bool,
) {
    let taken = transferred.into_entry();
    daemon.migrations.note_verified_accepted(migration, taken.child);
    if let Some(pool) = daemon.disk_pool() {
        pool.register_cell(taken.child, taken.path);
    }
    daemon.migrations.note_incoming_accepted(migration, taken.child, true, from_receiving);
}

/// Removes any files in `staged` not named in `files`: segments pre-copied in an earlier round
/// and later reaped on the source before hand-over (board 5376), plus any unlisted control
/// files (board 11530). Walks `staged` directly without skipping daemon marker names.
async fn prune_extra_files(staged: &Path, files: &[FileDigest]) -> std::io::Result<()> {
    let keep: HashSet<&str> = files.iter().map(|digest| digest.path.as_str()).collect();
    prune_dir(staged, &keep).await
}

/// Read-only counterpart of [`prune_extra_files`] for post-rename retries (`moved_before`,
/// review 402 #2454): returns the first file present in `dir` that is not listed in `files`,
/// ensuring an incomplete manifest omitting `local-checkpoint` or a live segment cannot skip
/// source CRC comparison against the destination directory.
async fn extra_files(dir: &Path, files: &[FileDigest]) -> std::io::Result<Option<String>> {
    let keep: HashSet<&str> = files.iter().map(|digest| digest.path.as_str()).collect();
    find_extra_in_dir(dir, &keep).await
}

async fn find_extra_in_dir(root: &Path, keep: &HashSet<&str>) -> std::io::Result<Option<String>> {
    let mut stack = vec![(root.to_owned(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let mut entries = host_fs::aio::read_dir(&dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let relative =
                if prefix.is_empty() { name.into_owned() } else { format!("{prefix}/{name}") };
            if entry.file_type().await?.is_dir() {
                stack.push((path, relative));
            } else if !keep.contains(relative.as_str()) {
                return Ok(Some(format!(
                    "destination holds {relative:?} which is omitted from the hand-over manifest"
                )));
            }
        }
    }
    Ok(None)
}

/// Completes durable acceptance finalization for a migration already recorded accepted in
/// `host`'s journal (board 5721, board 15163, review 273 #1512, board 15206, review 354
/// #2086, #2088, review 355 #2092, #2093).
async fn finish_accepted(
    daemon: &Arc<Daemon>,
    host: &Arc<ephemeral_host::Host>,
    migration: u64,
) -> Result<(), Status> {
    finish_accepted_with_hook(daemon, host, migration, || std::future::ready(())).await
}

async fn finish_accepted_with_hook<F, Fut>(
    daemon: &Arc<Daemon>,
    host: &Arc<ephemeral_host::Host>,
    migration: u64,
    after_read_accepted: F,
) -> Result<(), Status>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    // Accepted before: what is left of noting it so, as asking again finishes it (board
    // 5721): its acceptance made durable again, and the cell noted taken. A failure past
    // the acceptance's writing left it there but not for good; answered yes at once, a
    // crash then lost it, and its entry, its cell's source having let the cell go.
    let Some(child) = host.accepted_cell(migration).await.map_err(journal)? else {
        forget(daemon, migration);
        return Ok(());
    };
    after_read_accepted().await;
    // Hold `taking(child)` across acceptance revalidation, `note_taken_held`,
    // `transfer_promotion`, and `complete_accepted`. Because `release`, `hand_over_on`,
    // `abort_on`, `migrate_on`, `promote::promote_on`, and `cells::delete_alone` all acquire
    // `taking(child)` before mutating acceptance, the journal, `MARKER`, staged promotion, or
    // `DiskPool`, this prevents duplicate hand-overs from recreating released acceptance
    // (review 358 #2119) and serializes against outgoing hand-over, promotion retirement, and
    // deletion (review 354 #2088, review 357 #2108) while never failing `EBUSY` on a live
    // guest writer (review 355 #2093), never skipping `transfer_promotion` (review 356 #2103),
    // and always durably finalizing a `Receiving` journal entry (review 356 #2104).
    let _taking = taking(daemon, child).await;
    if !host.accepted(migration).await.map_err(journal)? {
        forget(daemon, migration);
        return Ok(());
    }
    finalize_accepted_held(
        daemon,
        host,
        migration,
        child,
        Acceptance::Retry(NotePurpose::FinishAccepted),
    )
    .await
}

async fn prune_dir(root: &Path, keep: &HashSet<&str>) -> std::io::Result<()> {
    let mut stack = vec![(root.to_owned(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let mut entries = host_fs::aio::read_dir(&dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let relative =
                if prefix.is_empty() { name.into_owned() } else { format!("{prefix}/{name}") };
            if entry.file_type().await?.is_dir() {
                stack.push((path, relative));
            } else if !keep.contains(relative.as_str()) {
                host_fs::aio::remove_file(&path).await?;
            }
        }
    }
    Ok(())
}

/// Gives the migration `request` names up, if this host holds it not yet.
pub(crate) async fn abort(
    daemon: &Arc<Daemon>,
    request: MigrateAbortRequest,
) -> Result<(), Status> {
    to_the_end(daemon, give_up(Arc::clone(daemon), request.migration)).await
}

async fn give_up(daemon: Arc<Daemon>, migration: u64) -> Result<(), Status> {
    let Ok(host) = ephemeral_host::host_on(&daemon.host) else { return Ok(()) };
    if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
        return Ok(());
    }
    // Accepted while this waited its turn: refused not ([`refuse`]).
    let Some((_taking, entry)) = held(&daemon, &host, migration).await? else { return Ok(()) };
    let _cell_hold = crate::cells::hold_cell_alone(&daemon, &entry.path)
        .await
        .map_err(|errno| status("holding the cell directory", errno))?;
    mark_retiring(&daemon, migration);
    refuse(&daemon, &host, &entry, Errno::EAGAIN, "migration aborted by source").await?;
    count(&COUNTS.taken_given_up, 1);
    Ok(())
}

/// Gives up the migration taking `entry`'s cell: its cell, if taken into place, then its
/// entry and reference, then its files. Dropped part way, a staging an entry names is one a
/// retry of its migration may take for whole, a kept segment's file made again of holes alone
/// (board 5721).
///
/// A migration this host accepted is never given up, its entry a migration's still, its noting
/// of the cell taken having failed after it was accepted: the cell taken into place is the one
/// copy once its source hears so. It is noted taken instead. An abort, or the reaper, waiting
/// behind that hand-over dropped it (Codex's review, hotbed review 83; board 5372).
async fn refuse(
    daemon: &Arc<Daemon>,
    host: &Arc<ephemeral_host::Host>,
    entry: &Entry,
    errno: Errno,
    reason: &str,
) -> Result<(), Status> {
    if let Some((migration, _)) = entry.receiving() {
        // Mark retiring at the common refusal boundary so no concurrent `renew` can
        // acknowledge a migration once refusal starts (from `prepare`, `held`, `take_over`,
        // `abort`, or `reap_idle`, review 330 #1955, review 331 #1963).
        mark_retiring(daemon, migration);
        if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
            log::warn!("cladefsd: migration {migration:x} accepted: noted taken, not given up");
            return finalize_accepted_held(
                daemon,
                host,
                migration,
                entry.child,
                Acceptance::Retry(NotePurpose::FinishAccepted),
            )
            .await;
        }
        daemon.migrations.clear_verified_accepted(migration, entry.child);
    }
    let retired = async {
        host.drop_moved(entry).await.map_err(journal)?;
        retire(daemon, host, entry, RetireKind::Refuse).await
    }
    .await;
    if let Some((migration, _)) = entry.receiving() {
        forget(daemon, migration);
        if retired.is_ok() {
            let staged = staging(&entry.path, migration);
            if let Err(err) = drop_staged(daemon.host.local(), &staged).await {
                log::warn!("cladefsd: dropping {}, refused: {err}", staged.display());
            }
        }
        // Always clear `active` and publish the failure even if `drop_moved` or `retire`
        // failed partway (e.g., `Host::forget` unlinked the entry before `sync_dir` failed),
        // so `WaitEphemeralHandOver` cannot strand waiting forever (review 355 #2094).
        daemon.migrations.note_incoming_failed(entry.child, migration, errno, reason.to_owned());
    }
    retired
}

/// Removes the directory `staged`, if there, durably: no crash brings it back. cladefs: as a
/// cell directory goes (`local_cell::remove_cell_dir`), so that what its files took of the
/// disk, counted as they were staged, goes with them (board 8451).
pub(super) async fn drop_staged(
    local: &Arc<local_cell::Host>,
    staged: &Path,
) -> std::io::Result<()> {
    if !host_fs::aio::exists(staged).await? {
        return Ok(());
    }
    host_fs::blocking_async(|| {
        local_cell::remove_cell_dir_on(local, staged).map_err(std::io::Error::other)
    })
    .await
}

/// Notes migration `migration` goes on, its source there still: `NOT_FOUND` if this host
/// takes it no more or has already committed to retiring it (board 5734, review 330 #1955).
pub(crate) fn renew(daemon: &Daemon, migration: u64) -> Result<(), Status> {
    if ephemeral_host::host_on(&daemon.host).is_err() {
        return Err(Status::not_found(format!("no migration {migration:x}")));
    }
    let mut heard = daemon.migrations.heard.lock().unwrap();
    match heard.get_mut(&migration) {
        Some(super::Heard::Active { at, .. }) => {
            *at = tokio::time::Instant::now();
            Ok(())
        }
        Some(super::Heard::Retiring) | None => {
            Err(Status::not_found(format!("no migration {migration:x}")))
        }
    }
}

/// Forgets this host accepted migration `migration`: its source let the cell go, and asks no
/// more (board 5734). The cell finalized first, durably ([`finalize_accepted_held`]).
pub(crate) async fn release(daemon: &Arc<Daemon>, migration: u64) -> Result<(), Status> {
    let Ok(host) = ephemeral_host::host_on(&daemon.host) else { return Ok(()) };
    // Return without unlinking when no acceptance record exists so a premature `Release` never
    // discards an active `Receiving` transfer or races to unlink a concurrent `host.accept`
    // before `host.note(&taken)` runs (review 339 #2024, review 341 #2026), while still
    // syncing `accepted/` so a retried `Release` after a failed directory sync makes any
    // prior unlink durable before acknowledging (review #954 #5476).
    let Some(child) = host.accepted_cell(migration).await.map_err(journal)? else {
        host.sync_accepted().await.map_err(|err| status("syncing accepted directory", err))?;
        return Ok(());
    };
    let _taking = taking(daemon, child).await;
    if !host.accepted(migration).await.map_err(journal)? {
        host.sync_accepted().await.map_err(|err| status("syncing accepted directory", err))?;
        return Ok(());
    }
    // `_taking` serializes against `hand_over_on`, `abort_on`, `migrate_on`,
    // `promote::promote_on`, and `cells::delete_alone` (review 355 #2095, review 357 #2108)
    // while ALWAYS finalizing any matching `Receiving` entry durably before deleting the
    // acceptance record even if a live writer or opening attempt holds `Claim::Writer`
    // (review 356 #2104).
    finalize_accepted_held(
        daemon,
        &host,
        migration,
        child,
        Acceptance::Retry(NotePurpose::Release),
    )
    .await?;
    daemon.migrations.clear_verified_accepted(migration, child);
    host.release(migration).await.map_err(|err| status("forgetting it accepted", err))
}

/// Gives up, every so often, each migration being taken on `daemon` that it heard nothing of
/// for `idle` (board 5734; spec_models::ephemeral, `TargetAbort`): its source crashed,
/// or the source's abort lost. Heard of for the first time, a migration's wait begins.
pub(crate) async fn reap(daemon: Arc<Daemon>, idle: Duration) {
    loop {
        tokio::time::sleep((idle / 4).max(Duration::from_millis(250))).await;
        if let Err(err) = reap_idle(&daemon, idle).await {
            log::warn!("cladefsd: giving up migrations idle too long: {err}");
        }
    }
}

async fn reap_idle(daemon: &Arc<Daemon>, idle: Duration) -> Result<(), Status> {
    super::handover::reap(daemon, idle).await;
    reap_idle_with_hook(daemon, idle, || std::future::ready(())).await
}

async fn reap_idle_with_hook<F, Fut>(
    daemon: &Arc<Daemon>,
    idle: Duration,
    before_retain: F,
) -> Result<(), Status>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    // Capture `prep_seq` BEFORE snapshotting active ephemeral migrations so any
    // migration inserted concurrently into `prepared`/`staging`/`heard` gets a sequence
    // strictly greater than `cutoff` and can never be pruned by this pass (board 11653).
    let cutoff = daemon.migrations.prep_seq.load(Ordering::Acquire);
    let outcome_ttl = idle.max(Duration::from_secs(60));
    daemon.migrations.incoming.lock().unwrap().prune(outcome_ttl);
    let Ok(host) = ephemeral_host::host_on(&daemon.host) else {
        return Ok(());
    };
    let ephemeral_taken: Vec<u64> = host
        .entries()
        .await
        .map_err(journal)?
        .iter()
        .filter_map(Entry::receiving)
        .map(|(id, _)| id)
        .collect();
    let all_taken: HashSet<u64> = ephemeral_taken.iter().copied().collect();
    // A journal rename can publish the taken entry before its directory
    // sync fails. Such a migration is still active for waiters but no
    // longer appears as Receiving. Redo its durability barrier and publish
    // under taking(child), even if its source never retries.
    let unpublished: Vec<_> = daemon
        .migrations
        .incoming
        .lock()
        .unwrap()
        .active
        .values()
        .copied()
        .filter(|id| !all_taken.contains(id))
        .collect();
    for migration in unpublished {
        match host.accepted(migration).await {
            Ok(false) => continue,
            Ok(true) => {
                if let Err(err) = finish_accepted(daemon, &host, migration).await {
                    log::warn!("cladefsd: retrying acceptance {migration:x} later: {err}");
                }
            }
            Err(err) => log::warn!("cladefsd: reading acceptance {migration:x}: {err}"),
        }
    }
    before_retain().await;
    // cladefs: what is kept of migrations being taken no more (board 8451, board 11653).
    // Entries stamped after `cutoff` were prepared concurrently and must stay.
    daemon
        .migrations
        .prepared
        .lock()
        .unwrap()
        .retain(|migration, seq| *seq > cutoff || all_taken.contains(migration));
    daemon
        .migrations
        .staging
        .lock()
        .unwrap()
        .retain(|migration, (seq, _)| *seq > cutoff || all_taken.contains(migration));
    let ephemeral_idle: Vec<u64> = {
        let mut heard = daemon.migrations.heard.lock().unwrap();
        heard.retain(|migration, state| match state {
            super::Heard::Active { seq, .. } => *seq > cutoff || all_taken.contains(migration),
            super::Heard::Retiring => all_taken.contains(migration),
        });
        let now = tokio::time::Instant::now();
        // Do not insert `Active` for IDs missing from `heard`: every live migration prepared
        // by this daemon already has an entry in `heard`, whereas an absent ID from the
        // snapshot was either already aborted/completed (must not be resurrected as renewable,
        // review 331 #1962) or left over from a prior daemon instance (`held` refuses it).
        let quiet = |migration: &u64| match heard.get(migration) {
            Some(super::Heard::Active { at, .. }) => now - *at >= idle,
            Some(super::Heard::Retiring) | None => true,
        };
        ephemeral_taken.into_iter().filter(|m| quiet(m)).collect()
    };
    for migration in ephemeral_idle {
        let Some((_taking, entry)) = (match held(daemon, &host, migration).await {
            Ok(found) => found,
            // Review 473 #2988: a child fenced by an in-flight background retirement must not
            // abort the entire reaper sweep; skip it and continue reaping other idle entries.
            Err(err) if err.code() == tonic::Code::Unavailable => {
                log::debug!(
                    "cladefsd: skipping idle migration {migration:x} while fenced: {}",
                    err.message()
                );
                continue;
            }
            Err(err) => return Err(err),
        }) else {
            continue;
        };
        // Another sweep will retry a busy cell. Never keep taking(child)
        // waiting for its writer at the expense of every other migration.
        let _cell_hold =
            match crate::cells::hold_cell_alone_within(daemon, &entry.path, Duration::ZERO).await {
                Ok(hold) => hold,
                Err(Errno::EBUSY) => continue,
                Err(errno) => return Err(status("holding the cell directory", errno)),
            };
        // Atomically check whether `migration` was renewed while waiting for `taking` or
        // `hold_cell_alone` (review 326 #1921) and mark it `Retiring` under the `heard` lock
        // before awaiting bucket retirement in `refuse` so no concurrent `renew` can
        // acknowledge it after expiry (review 330 #1955).
        {
            let mut heard = daemon.migrations.heard.lock().unwrap();
            if matches!(
                heard.get(&migration),
                Some(super::Heard::Active { at, .. }) if at.elapsed() < idle
            ) {
                continue;
            }
            heard.insert(migration, super::Heard::Retiring);
        }
        log::warn!("cladefsd: migration {migration:x} of {} idle {idle:?}: given up", entry.child);
        match refuse(
            daemon,
            &host,
            &entry,
            Errno::ETIMEDOUT,
            &format!("migration {migration:x} idle {idle:?}: given up"),
        )
        .await
        {
            Ok(()) => count(&COUNTS.taken_given_up, 1),
            Err(err) if err.code() == tonic::Code::Unavailable => {
                log::warn!(
                    "cladefsd: reaping idle migration {migration:x} deferred (unavailable): {}",
                    err.message()
                );
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// What `staged` lacks of `files`, each of its length, of its CRC if named: the first file it
/// lacks so, if any. A cell has files: a hand-over naming none names no cell.
async fn lacking(staged: &Path, files: &[FileDigest]) -> Option<String> {
    if files.is_empty() {
        return Some("the hand-over names no file".to_owned());
    }
    for FileDigest { path, len, crc } in files {
        let Some(at) = within(staged, path) else {
            return Some(format!("{path:?} leaves the cell"));
        };
        let found = host_fs::aio::metadata(&at).await.map(|metadata| metadata.len());
        // Unread: said below, with the error.
        if found.as_ref().ok() != Some(len) {
            return Some(format!("{path}: {found:?} bytes, not {len}"));
        }
        if let Some(expected) = crc {
            // Unread: no CRC, which differs from the one named, said below.
            let found = crc_of(&at).await.ok();
            if found != Some(*expected) {
                return Some(format!("{path}: CRC {found:?}, not {crc:?}"));
            }
        }
    }
    None
}

/// cladefs: the path in `staged` a peer's `path` names, if it names one in it: of names, each
/// neither empty nor `.` nor `..`, joined by `/` (board 5374). A peer's paths are untrusted
/// (AGENTS.md, Trust boundaries): an absolute one joined replaced `staged`, and one through
/// `..` left it, which every use of a peer's path checks here, never by itself.
pub(super) fn within(staged: &Path, path: &str) -> Option<PathBuf> {
    let normal = |name: &str| !matches!(name, "" | "." | "..");
    (!path.is_empty() && path.split('/').all(normal)).then(|| staged.join(path))
}

/// Syncs every file and directory under `dir`, and it.
pub(super) async fn sync_tree(root: &Path) -> std::io::Result<()> {
    let mut stack = vec![root.to_owned()];
    let mut dirs_post = Vec::new();
    while let Some(dir) = stack.pop() {
        dirs_post.push(dir.clone());
        let mut entries = host_fs::aio::read_dir(&dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if host_fs::aio::is_dir(&path).await? {
                stack.push(path);
            } else {
                host_fs::aio::File::open(&path).await?.sync_all().await?;
            }
        }
    }
    for dir in dirs_post.into_iter().rev() {
        host_fs::aio::sync_dir(&dir).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
