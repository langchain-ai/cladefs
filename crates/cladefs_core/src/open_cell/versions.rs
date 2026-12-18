// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Making, listing, sharing and opening cell versions.

use super::*;

/// cladefs: a version of a cell, as a VM snapshot holds it and its restores fork it
/// (`CellClient::make_version`, `DaemonConnection::open_forked`): the cell's tenant, its
/// ID and the version's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CellVersion {
    /// The cell's tenant.
    pub tenant: u64,
    /// The cell's ID, its cell's.
    pub cell: u64,
    /// The version's ID.
    pub version: u64,
}

/// cladefs: what a VM snapshot records for one extent device (`CellClient::snapshot_cell`):
/// either a bucket-backed version (restored by forking on any host), or a host-local ephemeral
/// cell quiesced at its latest commit (restored in place on the same host).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CellSnapshot {
    /// A bucket-backed version of a cell, forked on restore.
    Version(CellVersion),
    /// A host-local ephemeral cell quiesced at commit `committed`, reopened in place on restore
    /// (`EEXIST` if the cell was modified or replaced since the snapshot).
    LocalEphemeral {
        /// The cell's tenant.
        tenant: u64,
        /// The cell's ID.
        cell: u64,
        /// The cell's latest commit number when the snapshot was taken.
        committed: u64,
    },
}

/// cladefs: a version of a cell ([`OpenCell::versions`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionInfo {
    /// Its ID, unique in its cell.
    pub id: u64,
    /// Whether the cell's head names it: forks of it on other hosts are made then.
    pub uploaded: bool,
    /// Whether forks of it into other tenants' cells are made.
    pub shared: bool,
}

impl VersionInfo {
    pub(super) fn list(versions: local_cell::upload::Versions) -> Vec<Self> {
        let uploaded = (versions.uploaded.into_iter()).map(|version| VersionInfo {
            id: version.id,
            uploaded: true,
            shared: version.shared,
        });
        let local = (versions.local.into_iter()).map(|(_, made)| VersionInfo {
            id: made.id,
            uploaded: false,
            shared: false,
        });
        uploaded.chain(local).collect()
    }
}

impl OpenCell {
    /// cladefs: makes a version of the cell (doc-18, doc-20): a name for its state as of its
    /// last commit, once nothing is open, as [`OpenCell::fork_quiescent`] checks. One local
    /// commit closing its segment, durable here when this returns; nothing goes to the bucket on
    /// the way: the cell's head names it once its segment is uploaded, behind. Of the versions,
    /// the newest `keep_last` are kept then, if given, the rest dropped. Returns its ID.
    /// `ENOTSUP` without an uploader, which names versions.
    pub async fn make_version(&self, keep_last: Option<u32>) -> Result<u64, Error> {
        let admitted = self.admit(Changing::Versions)?;
        admitted.uploader().ok_or(Errno::ENOTSUP)?;
        // Serialize version-source bookkeeping with `drop_versions` (board 15845) before taking
        // `opening.write` inside `at_rest`, so a concurrent drop can never remove a version before
        // `made_version_on` runs and resurrect its stale source record.
        let _versions_ops = self.versions_ops.write(&self.halt).await?;
        // cladefs: count versions, commit, and update `VERSIONS_MADE` under `at_rest`'s `opening`
        // write lock so concurrent `MakeVersion` calls serialize both `MAX_VERSIONS` (board 5554)
        // and source-path bookkeeping without pruning a newer maker's record (board 15829,
        // review 460 #2931).
        self.at_rest(&admitted, async {
            self.within_versions(keep_last).await?;
            let id = self.commit_version(&admitted, keep_last, true).await?;
            let named = self.versions().into_iter().map(|version| version.id).collect();
            #[cfg(test)]
            self.pause_before_made_version().await;
            host_cell::made_version_on(&self.host, self.cell(), id, &self.path, &named);
            Ok(id)
        })
        .await
    }

    #[cfg(test)]
    pub(super) async fn pause_before_made_version(&self) {
        let hook = self.before_made_version.lock().unwrap().take();
        if let Some((entered, proceed)) = hook {
            let _ = entered.send(());
            let _ = proceed.await;
        }
    }

    /// cladefs: `Ok` if a version, keeping the newest `keep_last` if given, leaves the cell within
    /// the most versions its head names (`layout::MAX_VERSIONS`, doc-18): a window of them does,
    /// dropping the oldest; or fewer named, and made here, than the most. `EMLINK` otherwise, as
    /// a version made would be named, past it, by every state published after, whose writes
    /// serialize them all (TASK-570). Checked where versions are made, not named: a version made is
    /// told made, and named once uploaded, whatever.
    pub(super) async fn within_versions(&self, keep_last: Option<u32>) -> Result<(), Error> {
        let most = bucket_cell::layout::MAX_VERSIONS;
        if keep_last.is_some_and(|keep| (keep as usize) <= most) {
            // Drain any asynchronous scratch-version drops from completed live forks BEFORE a
            // windowed `make_version(Some(k))` cuts so a live host never trims an older user
            // version behind a pending scratch version, and propagate any terminal failure that
            // stopped the writer during the flush (review 850 #4981, review 853 #4997).
            if let Some(uploader) = self.uploader.as_ref() {
                uploader.flush_pending_drops().await;
                self.uploading()?;
            }
            return Ok(());
        }
        let mut versions = self.versions().len();
        if versions >= most
            && let Some(uploader) = self.uploader.as_ref()
        {
            // Drain any asynchronous scratch-version drops from completed live forks before
            // refusing a new version or fork with `EMLINK` (board 16542, review 853 #4997).
            uploader.flush_pending_drops().await;
            self.uploading()?;
            versions = self.versions().len();
        }
        if versions >= most {
            let why = format!("the cell has {versions} versions, the most it may: drop some");
            return Err(Error::new(anyhow::Error::new(Errno::EMLINK).context(why)));
        }
        Ok(())
    }

    /// cladefs: commits a version as [`OpenCell::make_version`] does, of the open cell quiescent if
    /// `quiescent` (`LocalCell::commit_version`), and returns its ID.
    pub(super) async fn commit_version(
        &self,
        admitted: &Admitted<'_>,
        keep_last: Option<u32>,
        quiescent: bool,
    ) -> Result<u64, Error> {
        let id = node_local::sim_random_u64().unwrap_or_else(rand::random).max(1);
        self.commit_version_with_id(admitted, id, keep_last, quiescent).await?;
        Ok(id)
    }

    /// cladefs: commits a version with a caller-chosen `id` (used by [`Self::fork_live_local`] so
    /// the scratch ID is pinned in `pending_drops.held` before `LocalCell` makes it listable;
    /// review 902 #5308).
    pub(super) async fn commit_version_with_id(
        &self,
        admitted: &Admitted<'_>,
        id: u64,
        keep_last: Option<u32>,
        quiescent: bool,
    ) -> Result<(), Error> {
        admitted.uploader().ok_or(Errno::ENOTSUP)?;
        let version = bucket_cell::layout::NewVersion { id, keep_last };
        admitted.local().commit_version(version, quiescent).await.map_err(|err| match err
            .is::<NotQuiescent>(
        ) {
            true => Error::new(anyhow::Error::new(Errno::EBUSY).context(err)),
            false => Error::new(err),
        })?;
        Ok(())
    }

    /// cladefs: the versions of the cell, oldest first: those its head names, uploaded,
    /// then those made here that it names not yet. None without an uploader. Local: it never waits
    /// for the bucket (board 17463).
    pub fn versions(&self) -> Vec<VersionInfo> {
        let Some(uploader) = self.uploader.as_ref() else { return Vec::new() };
        VersionInfo::list(uploader.versions())
    }

    /// Versions after recovery of an unfinished take has confirmed its first state.
    pub async fn recovered_versions(&self) -> Result<Vec<VersionInfo>, Errno> {
        let Some(uploader) = self.uploader.as_ref() else { return Ok(Vec::new()) };
        Ok(VersionInfo::list(uploader.recovered_versions().await.map_err(upload_errno)?))
    }

    /// cladefs: the IDs of the versions [`OpenCell::versions`] says, uploaded or not, unless its
    /// writer's head is busy this instant: what a test reads without awaiting, its daemon's state
    /// taken at one instant (board 15001). Returns `(ids, settled)` where `settled` is `false`
    /// while lazy open is still settling (review 1031 #5659).
    #[cfg(madsim)]
    pub fn try_versions(&self) -> Option<(BTreeSet<u64>, bool)> {
        let Some(uploader) = self.uploader.as_ref() else { return Some((BTreeSet::new(), true)) };
        let (versions, settled) = uploader.try_versions()?;
        let uploaded = versions.uploaded.into_iter().map(|version| version.id);
        Some((
            uploaded.chain(versions.local.into_iter().map(|(_, made)| made.id)).collect(),
            settled,
        ))
    }

    /// cladefs: drops the versions `ids` names: the head names them no more, those not uploaded yet
    /// never. Forks of one keep what they inherited of it until they go.
    pub async fn drop_versions(&self, ids: &BTreeSet<u64>) -> Result<(), Error> {
        let admitted = self.admit(Changing::Versions)?;
        let uploader = admitted.uploader().ok_or(Errno::ENOTSUP)?;
        let _versions_ops = self.versions_ops.write(&self.halt).await?;
        #[cfg(test)]
        self.drop_reached_uploader.store(true, std::sync::atomic::Ordering::Release);
        // cladefs: forgotten as made here, dropped, failed, or cancelled: a drop that failed or
        // was cancelled mid-flight may already have suppressed or removed the version in the
        // uploader, and one that didn't is the caller's to retry, which needs no open cell made
        // here (TASK-610, review 515 #3299). Dropped before `_versions_ops`.
        struct ForgetOnDrop<'a> {
            host: &'a crate::Host,
            cell: CellId,
            ids: &'a BTreeSet<u64>,
        }
        impl Drop for ForgetOnDrop<'_> {
            fn drop(&mut self) {
                host_cell::dropped_versions_on(self.host, self.cell, self.ids);
            }
        }
        let _forget = ForgetOnDrop { host: &self.host, cell: self.cell(), ids };
        #[cfg(test)]
        self.pause_before_drop_uploader().await;
        uploader.drop_versions(ids).await.map_err(upload_errno)?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn pause_before_drop_uploader(&self) {
        let hook = self.before_drop_uploader.lock().unwrap().take();
        if let Some((entered, proceed)) = hook {
            // Test harness may drop receiver before waiting.
            let _ = entered.send(());
            // Test harness may cancel the future without sending `proceed`.
            let _ = proceed.await;
        }
    }

    /// cladefs: shares the version `id`, if `shared`, or no longer: forks of it into other tenants'
    /// cells are made while it is shared (`EACCES` otherwise), those made living on. Once every
    /// commit ordered so far is uploaded: a version made is named by the cell's head only once its
    /// segment is (`make_version`), by this open cell's writer or by the one an open cell let go of
    /// and opened again took the cell with, so that a version just made is shared, not refused as
    /// unknown (`ENOENT`).
    pub async fn share_version(&self, id: u64, shared: bool) -> Result<(), Error> {
        let admitted = self.admit(Changing::Versions)?;
        let uploader = admitted.uploader().ok_or(Errno::ENOTSUP)?;
        self.make_uploaded().await?;
        Ok(uploader.share_version(id, shared).await.map_err(upload_errno)?)
    }

    /// cladefs: the version of its cell it is at, if it is one ([`OpenCell::open_version_at`]).
    pub fn version(&self) -> Option<u64> {
        self.local.version()
    }

    /// cladefs: opens the version `id` of the cell at `path`, which must not exist, as the daemon
    /// opens a version for forks of it ([`OpenCell::create_at_version`]), once the version is
    /// uploaded: for tests of forks of versions.
    #[cfg(test)]
    pub fn open_version_at(&self, path: impl AsRef<Path>, id: u64) -> Result<(), Error> {
        let path = path.as_ref();
        let kind = self.local.kind().ok_or(Errno::EINVAL)?;
        let url = self.local.bucket().ok_or(Errno::EINVAL)?;
        Self::create_at_version(path, (url, kind), self.local.description(), id)
    }

    /// cladefs: makes a cell directory at `path` on `host`, of the version `id` of `description`,
    /// running `extra` before removing the `unmade` marker so a failure in `extra` (such as copying
    /// attached bases or public markers, board 5388) discards the directory rather than leaving it
    /// marked made.
    pub fn create_at_version_with_on(
        host: &crate::Host,
        path: &Path,
        (url, kind): (&str, Kind),
        description: local_cell::Description,
        id: u64,
        extra: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        local_cell::create_cell_dir(path).map_err(|err| match err.kind() {
            std::io::ErrorKind::AlreadyExists => Error::new(Errno::EEXIST),
            _ => Error::new(anyhow::Error::new(err).context(format!("making {}", path.display()))),
        })?;
        let made =
            local_cell::create_host_at_version_on(host.local(), path, description, url, kind, id)
                .map_err(Error::new)
                .and_then(|()| extra())
                .and_then(|()| local_cell::made_host_on(host.local(), path).map_err(Error::new));
        if let Err(err) = made {
            crate::host_cell::discard_on(host, path);
            return Err(err);
        }
        Ok(())
    }

    /// cladefs: makes a cell directory at `path`, which must not exist, of the version `id` of the
    /// cell `description` names, of `kind`, kept in the bucket at `url`: what the daemon opens a
    /// version in for forks of it on a host, nothing writing it.
    #[cfg(not(madsim))]
    pub fn create_at_version(
        path: &Path,
        (url, kind): (&str, Kind),
        description: local_cell::Description,
        id: u64,
    ) -> Result<(), Error> {
        Self::create_at_version_with_on(
            crate::Host::process(),
            path,
            (url, kind),
            description,
            id,
            || Ok(()),
        )
    }

    /// cladefs: makes a version, uploaded, and opens it at `path` as [`OpenCell::open_version_at`]
    /// does: for tests of forks of versions.
    #[cfg(test)]
    pub async fn uploaded_version_at(&self, path: impl AsRef<Path>) -> Result<u64, Error> {
        let id = self.make_version(None).await?;
        self.make_uploaded().await?;
        host_fs::may_block(|| self.open_version_at(path, id))?;
        Ok(id)
    }
}
