// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Local, ephemeral and quiescent forks of an open cell.

use super::*;

impl OpenCell {
    /// cladefs: forks the open cell, as of its last commit, made uploaded first, and returns the
    /// fork's cell: a new cell of `cell`, its ID the bucket's to give (`bucket_cell::objectid`,
    /// TASK-364), holding what it holds, whose open cell is a new directory at `path`, which
    /// [`OpenCell::open`] opens: `EEXIST` if anything is at `path`. The fork is made in the
    /// bucket alone, by the open cell's uploader, which keeps its cell in the bucket its
    /// description names: a commit naming the child, whose acknowledgement gives the child its
    /// record, inheriting the open cell's extents rather than copies (doc-7, Forks). The child's
    /// directory is made then, its open cell recovering the child from the bucket as it opens, its
    /// extents read from there, or the host's cache (`host_cell::fork`, TASK-165.7, TASK-165.9).
    /// A fork that fails is deleted in the bucket, as the fork's alone, and leaves nothing at
    /// `path`.
    ///
    /// A fork of a version commits nothing in object storage: its child's record is the fork, which
    /// fails with `ENOENT` once the version is deleted (`Uploader::forked`).
    ///
    /// cladefs: in a span of its own, `store.fork` (`bucket_cell::trace`, TASK-258).
    pub async fn fork(&self, path: impl AsRef<Path>, tenant: u64) -> Result<CellId, Error> {
        let cell = self.new_child(tenant).await?;
        self.fork_to(path, cell).await?;
        Ok(cell)
    }

    /// cladefs: forks the open cell, at a version, to a new cell of `tenant`'s, an ephemeral cell
    /// kept on this host alone, whose open cell is made at `path` (doc-25, TASK-698.3;
    /// `host_cell::fork_ephemeral`), and returns its cell: `EINVAL` of an open cell at no version,
    /// `ENOTSUP` on a host keeping no ephemeral cells.
    pub async fn fork_ephemeral(
        &self,
        path: impl AsRef<Path>,
        tenant: u64,
    ) -> Result<CellId, Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        if !uploader.is_at_version() {
            return Err(Errno::EINVAL.into());
        }
        let cell = self.new_child(tenant).await?;
        let child = bucket_cell::layout::Child {
            cell,
            owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
        };
        let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
            Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
        };
        let forking = host_cell::fork_ephemeral_on(
            &self.host,
            admitted.local(),
            uploader,
            path.as_ref(),
            child,
            inherited,
        );
        self.fork_span(cell).run_async(forking).await?;
        Ok(cell)
    }

    /// cladefs: forks the open cell, at a version, to a new ephemeral cell of `tenant`'s placed
    /// directly inside `parent_dir/<CELL_PADDED>` so the ephemeral host journal records its final
    /// canonical path without a post-create rename (hotbed question 547).
    pub async fn fork_ephemeral_in(
        &self,
        parent_dir: impl AsRef<Path>,
        tenant: u64,
    ) -> Result<(CellId, std::path::PathBuf), Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        if !uploader.is_at_version() {
            return Err(Errno::EINVAL.into());
        }
        let cell = self.new_child(tenant).await?;
        let path = parent_dir.as_ref().join(base32_id::Padded(cell.id).to_string());
        let child = bucket_cell::layout::Child {
            cell,
            owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
        };
        let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
            Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
        };
        let forking = host_cell::fork_ephemeral_on(
            &self.host,
            admitted.local(),
            uploader,
            &path,
            child,
            inherited,
        );
        self.fork_span(cell).run_async(forking).await?;
        Ok((cell, path))
    }

    /// cladefs: a fork's child, the cell of a new cell of `tenant`'s, its ID the open cell's
    /// bucket's to give. One with no uploader forks nothing (`EROFS`). An open cell with a writer
    /// forks to no
    /// cell of another tenant's than its own unless it is the default tenant's (`EACCES`,
    /// `host_cell::may_fork_into`, TASK-395.9): refused before the bucket gives an ID.
    pub(super) async fn new_child(&self, tenant: u64) -> Result<CellId, Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        host_cell::may_fork_into(self.cell(), uploader, tenant)?;
        Ok(host_cell::new_cell(uploader.bucket(), tenant).await.map_err(upload_errno)?)
    }

    /// cladefs: forks the open cell as [`OpenCell::fork`] does, to `cell`, whatever its ID: so the
    /// tests make a fork whose child's ID another cell took, which IDs given out by the bucket
    /// never are, to show a fork refuses it (`EEXIST`) and harms no other cell (TASK-79.82).
    pub async fn fork_to(&self, path: impl AsRef<Path>, cell: CellId) -> Result<(), Error> {
        let forking = async {
            let admitted = self.admit(Changing::Cell)?;
            self.fork_at_version(&admitted, path.as_ref(), cell, false).await
        };
        self.fork_span(cell).run_async(forking).await
    }

    /// cladefs: forks the open cell into a pre-allocated `cell` after checking cross-tenant fork
    /// permission ([`host_cell::may_fork_into`]), so daemon restore forks can place directly at
    /// `<disk>/cells/<TENANT>/<CELL>` without losing deferred durability (board 7420).
    pub async fn fork_into(&self, path: impl AsRef<Path>, cell: CellId) -> Result<(), Error> {
        let forking = async {
            let admitted = self.admit(Changing::Cell)?;
            let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
            host_cell::may_fork_into(self.cell(), uploader, cell.tenant)?;
            self.fork_at_version(&admitted, path.as_ref(), cell, false).await
        };
        self.fork_span(cell).run_async(forking).await
    }

    /// cladefs: checks whether this open cell can be forked into a child of `tenant`'s before any
    /// child ID is allocated (`host_cell::may_fork_into`; board 16541).
    pub fn may_fork_into(&self, tenant: u64) -> Result<(), Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        host_cell::may_fork_into(self.cell(), uploader, tenant)
    }

    /// cladefs: forks this writable open cell into a pre-allocated `cell` at `path`, synchronously
    /// committing and uploading a temporary scratch version, running the bucket fork protocol, and
    /// dropping the scratch version before returning. When `quiescent` is true, requires the cell
    /// to be at rest (`EBUSY` otherwise). Rejects at-version cells with `EINVAL`.
    pub async fn fork_into_quiescent(
        &self,
        path: impl AsRef<Path>,
        cell: CellId,
        quiescent: bool,
    ) -> Result<(), Error> {
        let forking = async {
            let admitted = self.admit(Changing::Cell)?;
            let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
            if uploader.is_at_version() {
                return Err(Errno::EINVAL.into());
            }
            host_cell::may_fork_into(self.cell(), uploader, cell.tenant)?;
            self.fork_at_version(&admitted, path.as_ref(), cell, quiescent).await
        };
        self.fork_span(cell).run_async(forking).await
    }

    /// cladefs: the span of a fork of it to `cell`.
    pub(super) fn fork_span(&self, cell: CellId) -> trace::Span {
        let span = trace::Span::start("store.fork");
        span.set_cell(self.cell());
        span.set_with(trace::CHILD, || cell.to_string());
        span
    }

    /// cladefs: forks the open cell, as [`OpenCell::fork`] says, to `cell` at `path`: an open cell
    /// at a version forks itself; any other, a version of its last commit, made (of it quiescent,
    /// if `quiescent`) and uploaded, an open cell at which, among the host cache's cells at
    /// versions ([`host_cell::version_dir`]), forks, then dropped, its child keeping what it
    /// inherits by its reference. Forks are of versions alone (TASK-508.3).
    pub(super) async fn fork_at_version(
        &self,
        admitted: &Admitted<'_>,
        path: &Path,
        cell: CellId,
        quiescent: bool,
    ) -> Result<(), Error> {
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        // cladefs: the child's owner, which every record of it in object storage names, whoever
        // writes it, so that another fork to its ID, whose owner differs, is told apart
        // (TASK-79.82, TASK-153.9).
        let child = bucket_cell::layout::Child {
            cell,
            owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
        };
        // cladefs: what is attached to it stays attached to the fork, a restored VM's too; and what
        // is public of it, and what it was forked from.
        let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
            Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
        };
        // Refused before anything is made, the version among it.
        host_cell::may_fork_into(self.cell(), uploader, cell.tenant)?;
        // cladefs: at rest, if `quiescent`, until its version is committed, no write coming
        // between: what follows forks the version, its writes after it its own (TASK-685.3).
        if uploader.is_at_version() {
            if quiescent {
                self.at_rest(admitted, async { Ok(()) }).await?;
            }
            return host_cell::fork_on(
                &self.host,
                admitted.local(),
                uploader,
                path,
                child,
                inherited,
            )
            .await;
        }
        // Serialize scratch-version lifetime with `make_version(keep_last)` and `drop_versions`
        // (`versions_ops.read` -> `opening.write`, matching `make_version`'s lock order) so
        // concurrent live forks run in parallel while retention cannot prune or race an active
        // scratch version before `fork_through_on` drops it synchronously.
        let _versions_ops = self.versions_ops.read(&self.halt).await?;
        let id = if quiescent {
            self.at_rest(admitted, async {
                self.within_versions(None).await?;
                self.commit_version(admitted, None, true).await
            })
            .await?
        } else {
            // Serialize scratch-version admission with `make_version` and quiescent forks so
            // writer forks cannot bypass `MAX_VERSIONS` (board 15830, review 460 #2932).
            let _opening = self.opening.write(&self.halt).await?;
            self.within_versions(None).await?;
            self.commit_version(admitted, None, false).await?
        };
        let uploaded = async {
            self.make_uploaded().await?;
            failpoint!("fork::uploaded");
            Ok::<(), Error>(())
        }
        .await;
        if let Err(err) = uploaded {
            // cladefs: undo the scratch version committed for this fork when uploading or the
            // handoff fails before `fork_through_on` takes ownership of it (board 5546, TASK-639).
            if let Err(drop_err) =
                uploader.drop_versions(&std::collections::BTreeSet::from([id])).await
            {
                log::error!(
                    "cladefs: fork of {:?} failed before fork_through, its version {id:x} not dropped: {drop_err}",
                    self.cell(),
                );
            }
            return Err(err);
        }
        host_cell::fork_through_on(
            &self.host,
            admitted.local(),
            uploader,
            id,
            path,
            child,
            inherited,
        )
        .await
    }

    /// Forks the open cell as [`OpenCell::fork`] does, but only once nothing is open
    /// ([`OpenCell::is_quiescent`]), and no write comes between that and the fork, which would
    /// seal it under its writer: `EBUSY` otherwise. So a running VM's open cell forks,
    /// its guest's filesystem frozen (TASK-39.3), as a snapshot of the VM does (TASK-39.1).
    pub async fn fork_quiescent(
        &self,
        path: impl AsRef<Path>,
        tenant: u64,
    ) -> Result<CellId, Error> {
        let cell = self.new_child(tenant).await?;
        self.fork_at_rest(path.as_ref(), cell).await?;
        Ok(cell)
    }

    /// cladefs: forks the open cell as [`OpenCell::fork_quiescent`] says. A VM process whose window
    /// holds private pages, whose bytes are the VM's, held by no extent, asks for no fork: it, or
    /// a VM snapshot's version, would name their sources, and a VM restored from it read their old
    /// bytes (TASK-203, backlog doc-13, doc-26). The guest's freeze writes them back and rebinds
    /// them first.
    pub(super) async fn fork_at_rest(&self, path: &Path, cell: CellId) -> Result<(), Error> {
        let admitted = self.admit(Changing::Cell)?;
        self.fork_span(cell).run_async(self.fork_at_version(&admitted, path, cell, true)).await
    }
}
