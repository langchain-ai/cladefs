// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Local and ephemeral forks of an immutable cell version.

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
            self.fork_at_version(&admitted, path.as_ref(), cell).await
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
            self.fork_at_version(&admitted, path.as_ref(), cell).await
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

    /// cladefs: the span of a fork of it to `cell`.
    pub(super) fn fork_span(&self, cell: CellId) -> trace::Span {
        let span = trace::Span::start("store.fork");
        span.set_cell(self.cell());
        span.set_with(trace::CHILD, || cell.to_string());
        span
    }

    /// Forks this open cell, which must be opened at an immutable version (`EINVAL` for a live
    /// writable cell), to `cell` at `path`.
    pub(super) async fn fork_at_version(
        &self,
        admitted: &Admitted<'_>,
        path: &Path,
        cell: CellId,
    ) -> Result<(), Error> {
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        if !uploader.is_at_version() {
            return Err(Errno::EINVAL.into());
        }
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
        host_cell::may_fork_into(self.cell(), uploader, cell.tenant)?;
        host_cell::fork_on(&self.host, admitted.local(), uploader, path, child, inherited).await
    }
}
