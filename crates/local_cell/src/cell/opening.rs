// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Opening, recovering and inspecting cell directories.

use super::*;

impl<D: Dir> Recovering<D> {
    /// Binds this cell to its owning bucket's live storage ratchet (board 15225) so open cells
    /// observe monotonic ratchet advances without closing and reopening.
    pub fn with_bucket_ratchet(&mut self, ratchet: Arc<formats::Ratchet>) {
        self.bucket_ratchet = Some(ratchet);
    }

    /// Underlying cell directory (for staging peer-recovered WAL segments before [`Self::reload_wal`]).
    pub(crate) fn dir(&self) -> &D {
        &*self.dir
    }

    /// Re-scans `self.dir` after peer WAL recovery has staged verified segment logs and own extents.
    pub(crate) fn reload_wal(&mut self) -> Result<(), Error> {
        self.wal = crate::wal::recover(&*self.dir, self.file.cell, None)?;
        Ok(())
    }

    /// The cell.
    pub fn cell(&self) -> CellId {
        self.file.cell
    }

    /// Its directory's host context, if backed by a host directory.
    pub(crate) fn host(&self) -> Option<&Arc<crate::Host>> {
        self.dir.host()
    }

    /// cladefs: the last commit its write-ahead log holds, if it holds any.
    pub fn last_commit_held(&self) -> Option<u64> {
        let segments = self.wal.segments.iter().map(|(footer, _)| &footer.contents);
        let closing = self.wal.closing.values().flatten();
        segments.chain(closing).filter_map(|contents| contents.commits.last().copied()).last()
    }

    /// cladefs: whether it recovered a write-ahead log: segments not yet in its cell's bucket.
    pub fn has_wal(&self) -> bool {
        !self.wal.segments.is_empty() || !self.wal.closing.is_empty()
    }

    /// The URL of the bucket its cell is kept in, if its description names one.
    pub fn bucket(&self) -> Option<&str> {
        self.file.bucket.as_deref()
    }

    /// The fencing token of its placement, if it was placed (TASK-39.7).
    pub fn token(&self) -> Option<u64> {
        self.file.token
    }

    /// cladefs: its cell's kind, if its description names one (TASK-364, doc-20).
    pub fn kind(&self) -> Option<Kind> {
        self.file.kind
    }

    /// cladefs: the version of its cell it is at, if its description names one: its
    /// cell's state at it, which nothing writes (doc-18, TASK-476).
    pub fn version(&self) -> Option<u64> {
        self.file.version
    }

    /// The cell's commit its write-ahead log goes on from: the last the bucket acknowledged of
    /// its commits, if it acknowledged any.
    pub fn start(&self) -> Option<u64> {
        self.wal.start
    }

    /// cladefs: whether `commit`, a cell's last, is its write-ahead log's start or one of its
    /// commits: a cell whose last commit is never moved on from the log, which then diverged
    /// not ([`bucket_cell::Error::Diverged`], TASK-345).
    pub fn holds_commit(&self, commit: Option<u64>) -> bool {
        let wal = self.wal();
        let mut commits = wal.segments().flat_map(|(footer, _)| &footer.contents.commits);
        commit == wal.start() || commit.is_some_and(|commit| commits.any(|&own| own == commit))
    }

    /// cladefs: whether its write-ahead log holds `commit`, a member's last (TASK-678's review): a
    /// commit of `commit`'s writer at or past its place, or its start. A writer makes one sequence,
    /// so a log holding a commit of its past `commit`'s place holds `commit` too. Its segments'
    /// footers name only some of their commits, each segment's last: a log holding `commit` may be
    /// found not to, which costs a take its seed, never its safety.
    pub fn holds_commits(&self, commit: Option<u64>) -> bool {
        use extent_frame::segment::{epoch_of, writer_of};
        let Some(commit) = commit else { return true };
        let segments = self.wal.segments.iter().map(|(footer, _)| &footer.contents);
        let closing = self.wal.closing.values().flatten();
        let mut commits = segments.chain(closing).flat_map(|contents| &contents.commits);
        let of =
            |own: u64| writer_of(own) == writer_of(commit) && epoch_of(own) >= epoch_of(commit);
        self.wal.start.is_some_and(of) || commits.any(|&own| of(own))
    }

    /// The write-ahead log, as its directory holds it: stamped as it was.
    fn wal(&self) -> Wal<u64> {
        Wal::of(self.wal.start, self.wal.segments.iter().cloned())
    }

    /// Whether its write-ahead log holds nothing.
    pub fn is_empty(&self) -> bool {
        self.wal.segments.is_empty()
    }

    /// Whether its write-ahead log follows the cell whose end a writer found as `taken` says:
    /// unless the cell moved on from it ([`bucket_cell::Error::Diverged`]). What a cell asks
    /// of the cell as recovery found it before taking its head, so that a cell plainly stale
    /// fences no writer.
    pub fn follows(&self, taken: &bucket_cell::TakenCell) -> bool {
        self.wal().rebase(taken).is_ok()
    }

    /// Drops its write-ahead log, the commits it holds never acknowledged lost: what `cladefsctl
    /// take` does of a cell whose log diverged (doc-14, Opening a cell). Its start goes with it:
    /// an empty log follows any cell. Durably, before the cell opens past it: a crash after
    /// brings none of it back, whose commits the cell moved on from, to upload after the cell's
    /// own since (TASK-295).
    pub fn drop_wal(&mut self) -> Result<(), Error> {
        // cladefs: its writer's copies, which it holds no more, said so first, durably: a crash
        // while the log goes, or while members' logs are restored into it, must not leave a log
        // that counts as one (TASK-683's review).
        if !self.file.writer_copies.is_empty() {
            self.file.writer_copies.clear();
            let text = self.file.text_for_storage(crate::layout::storage_for_dir(&*self.dir))?;
            self.dir.replace(DESCRIPTION, text.as_bytes())?;
            self.dir.sync_dir("")?;
        }
        let dir = &*self.dir;
        let cell = self.file.cell;
        // cladefs: those closed again, not framed, their raw files and logs going (TASK-411.9).
        self.wal.drop_closing(dir, cell)?;
        for (footer, number) in std::mem::take(&mut self.wal.segments) {
            let segment = SegmentId { cell: cell.id, number };
            self.remove_files([segment_path(segment)], &footer);
        }
        for kind in [SEGMENTS, EXTENTS] {
            if let Err(err) = dir.sync_dir(&cell_dir(kind, cell.id))
                && !not_found(&err)
            {
                return Err(err.into());
            }
        }
        // Dropping local WAL also invalidates any local-punch tail (best-effort; may not exist).
        let _ = dir.remove(crate::layout::LOCAL_PUNCH);
        self.wal.start_file.write(dir, None)?;
        dir.barrier()?;
        self.wal.start = None;
        Ok(())
    }

    /// Removes the files at `paths`, and those of the extents stored on their own `footer` names.
    fn remove_files(&self, paths: impl IntoIterator<Item = String>, footer: &Footer) {
        let own = footer.own_extents().map(extent_path);
        for path in paths.into_iter().chain(own) {
            if let Err(err) = self.dir.remove(&path)
                && !not_found(&err)
            {
                log::warn!("extent store: failed to remove {path}: {err}");
            }
        }
    }

    /// Opens the cell as `opening` says the bucket holds its cell (doc-14, Opening a cell):
    /// its write-ahead log put after the cell's end, by its commits, those of its segments that
    /// landed acknowledged, their files into the host's cache, and the rest stamped anew on the
    /// writer's chain ([`Wal::rebase`]), its start written first; or refused, if the cell moved
    /// on from it ([`bucket_cell::Error::Diverged`]). The cell's state is the bucket's, its
    /// extents there, with the log's segments' footers applied over it, their extents here; and
    /// another segment opens, past them. A version's cell holds its state alone, and no log.
    pub fn open(self, options: Options, opening: Opening) -> Result<LocalCell<D>, Error> {
        ensure!(!self.file.ephemeral, "an ephemeral cell opens as one (open_ephemeral)");
        let Self { dir, taken, claim, file, wal: mut recovered, bucket_ratchet } = self;
        let CellFile { block_size, cell, bucket, capacity, kind, version, .. } = file;
        let Opening { state, layer, taken: found, cache, keys, held } = opening;
        ensure!(state.cell == cell, "cell {cell} opened as {}", state.cell);
        // cladefs: the keys its writer's taking gives its epochs (doc-33, Keys); a version's cell,
        // taken by none, holds no segment of its own to key.
        let paths =
            found.as_ref().map_or(bucket_cell::layout::Paths::FLAT, |found| found.head.paths);
        // cladefs: authenticate every recovered segment (both unframed raw/log segments and whole
        // framed segments' trailer, table, and footer MAC) under `keys` BEFORE framing raw logs,
        // rebasing, or trusting `local-punch` (C2), then frame any remaining raw logs under `keys`
        // (TASK-411.9).
        recovered.verify_read_only(&*dir, cell, &keys)?;
        recovered.close(&*dir, cell, &keys, false, bucket_ratchet.as_deref())?;
        // cladefs: what the bucket acknowledged goes into the host's cache by a rename when they
        // share a filesystem, or seeded from in-RAM upload buffers when the cache was explicitly
        // configured on separate NVMe mounts (`allows_cross_device`, board 17308). Accidental
        // cross-FS mismatches on single-mount setups are still refused up front (TASK-359).
        if let (Some(cache), Some(here)) = (&cache, dir.disk().and_then(|disk| disk.dev())) {
            ensure!(
                cache.accepts_cell_dev(here),
                "the cell is on another filesystem than the host's cache at {}: the cell's \
                 segments go into the cache by renaming them",
                cache.dirs_display()
            );
        }
        // Stamped as the directory holds them: those the rebase stamps anew upload so.
        let stamped: BTreeMap<u64, Footer> =
            recovered.segments.iter().map(|(footer, number)| (*number, footer.clone())).collect();
        let mut wal = Wal::of(recovered.start, recovered.segments);
        let mut start_file = recovered.start_file;
        let (Rebased { landed }, chain) = match &found {
            Some(found) => {
                let rebased = wal.rebase(found)?;
                start_file.write(&*dir, wal.start())?;
                // Its footers from now on follow those stamped anew.
                let mut chain = found.chain;
                for (footer, _) in wal.segments() {
                    chain = chain.admit(footer).expect("a log rebased follows the writer's chain");
                }
                (rebased, chain)
            }
            None => {
                ensure!(wal.is_empty(), "the cell at version {cell} holds commits of its own");
                (Rebased { landed: Vec::new() }, Chain::new(cell, 0, 0, 0))
            }
        };
        // What the head already names is in the bucket: remove landed local files WITHOUT
        // adopting them into the host's part-cache, because coalesced repacking can upload a
        // repacked object at `(footer.segment, footer.epoch)` whose layout differs from this
        // un-repacked local file (part-cache was already seeded with exact repacked bytes on PUT).
        let mut leaving = Vec::new();
        for (footer, number) in landed {
            let segment = SegmentId { cell: cell.id, number };
            leaving.push(segment_path(segment));
            leaving.extend((footer.own(paths)).map(|(extent, _)| extent_path(extent)));
        }
        remove_leaving(&*dir, leaving);

        // The cell: the bucket's state, the log's footers applied over it. cladefs: the bucket's
        // map of its extents its layer, shared, not copied, the log's its own over it (TASK-453).
        let mut replay = state.placed(|extents| Local {
            extents: Extents::over(extents, layer, cell),
            segments: HashMap::new(),
        });
        let mut named_own = BTreeSet::new();
        for (footer, number) in wal.segments() {
            let key = paths.segment(cell, footer.segment, footer.epoch);
            replay.extents.segments.insert(key, SegmentId { cell: cell.id, number: *number });
            replay.apply_contents(footer.segment, footer.epoch, &footer.contents, paths);
            named_own.extend(footer.own_extents());
        }
        // cladefs: a log ends with no commit unended (`wal::recover`, TASK-92.41).
        ensure!(replay.begun.is_none(), "cell {cell}'s log ends inside a commit");
        let head = wal.head().or(replay.last_commit);
        let epoch = head.map_or(0, epoch_of);
        let restate = replay.capacity.is_none() && found.is_some();
        let capacity = replay.capacity.unwrap_or(capacity);
        let bucket_cell::State { extents: Local { mut extents, .. }, root, spent, lengths, .. } =
            replay;
        // cladefs: the lengths of its segments' data the bucket's state knows: what their density
        // is measured against, with no request (doc-27).
        for (key, len) in &lengths {
            extents.sized(key, *len);
        }
        // Past every extent of its own the cell holds: fxfs looks for what a crash left below
        // it (`Allocator::open`). Not the footers' next sequence, which their writers stamped
        // past their own floors (`Chain::close`), the next floor being the uploader's to say.
        let own = extents.lens().filter(|(extent, _)| extent.cell == cell.id);
        // cladefs: the bucket's state is authenticated, and its extents a cell's, of no last
        // sequence ([`LastSequence`]): saturating all the same, as no arithmetic on what was read
        // wraps (board 2762).
        let next_sequence =
            own.map(|(extent, _)| extent.sequence.saturating_add(1)).max().unwrap_or(0);
        let root = root.unwrap_or_default();
        remove_unheld(&*dir, cell.id, &extents, &named_own)?;

        // The segments it holds extents' data in, with the bytes of it each holds, and its own
        // extents' files. They must be there.
        let mut tracked: BTreeMap<SegmentId, (u64, bool)> = BTreeMap::new();
        for (_, number) in wal.segments() {
            tracked.insert(SegmentId { cell: cell.id, number: *number }, (0, false));
        }
        let holding = Holding::try_of(cell.id, extents.lens())?;
        let mut own_sizes = HashMap::new();
        // What of their data is here is in its own layer: the bucket's layer's is in the bucket.
        for (extent, entry) in extents.own() {
            match &entry.data {
                Data::Pieces(pieces) => {
                    for piece in pieces {
                        let bytes = &mut tracked.entry(piece.segment).or_insert((0, false)).0;
                        *bytes = bytes.checked_add(piece.len).with_context(|| {
                            format!("segment {:?} tracked bytes overflow", piece.segment)
                        })?;
                    }
                }
                Data::Own => {
                    let path = extent_path(*extent);
                    let file = dir.open(&path, true);
                    let file = file.with_context(|| format!("extent {extent:?}'s file"))?;
                    own_sizes.insert(*extent, file.size()?);
                }
                Data::Bucket(_) => {}
            }
        }
        let opened = (epoch, recovered.next, chain);
        let files = (options.open_files, keys.clone());
        let mut segments = Segments::open(&*dir, (cell.id, tracked), opened, files, false)?;
        let local_punch_enabled = bucket_ratchet
            .as_deref()
            .is_some_and(|r| r.storage() >= bucket_cell::layout::STORAGE_LOCAL_PUNCH_TAIL)
            && crate::layout::format_for_dir(&*dir)? >= 21;
        if local_punch_enabled && wal.segments().len() >= crate::upload::IN_FLIGHT {
            segments.set_sector_in_place(true);
        }
        let local_punch =
            LocalPunchState::recover(&*dir, &wal, found.as_ref(), cell, &extents, &mut segments)?;
        // cladefs: the sealed extents in each, read in the bucket once it is acknowledged there
        // (TASK-165.8).
        for (extent, entry) in extents.own() {
            segments.place(*extent, &entry.data);
        }
        let mut queued = Vec::new();
        let mut queued_total: u64 = 0;
        for (footer, number) in wal.segments() {
            let restamped = stamped.get(number) != Some(footer);
            let own = footer.contents.own.iter().try_fold(0u64, |acc, &(_, len)| {
                acc.checked_add(len)
                    .with_context(|| format!("segment {number} own extent bytes overflow"))
            })?;
            let bytes = segments
                .len(SegmentId { cell: cell.id, number: *number })
                .checked_add(own)
                .with_context(|| format!("segment {number} queued bytes overflow"))?;
            queued_total = queued_total
                .checked_add(bytes)
                .context("recovered WAL queued bytes total overflow")?;
            queued.push(Queued::new(*number, footer.clone(), restamped, bytes));
        }
        // cladefs: the versions its log's segments cut, which its cell's head names once their
        // segments are acknowledged (TASK-476).
        let cuts = version_cuts(&wal);
        let assembled = Assembled {
            options,
            extents,
            capacity,
            restate,
            holding,
            epoch,
            root,
            next_sequence,
            spent,
            segments,
            own_sizes,
            queue: Queue::new(wal.start(), queued),
            version: found.is_none(),
            cuts,
            start_file,
            cache,
            held,
            keys,
            ephemeral: None,
            checkpoint_bytes: 0,
            bucket_ratchet,
            paths,
            local_punch_enabled,
            local_punch,
        };
        Ok(LocalCell::assemble(
            (dir, taken, claim),
            (block_size, cell, bucket, kind, version),
            assembled,
        ))
    }
}

fn version_cuts<T>(wal: &Wal<T>) -> BTreeMap<u64, NewVersion> {
    (wal.segments())
        .filter_map(|(footer, _)| {
            let last = footer.contents.commits.last()?;
            Some(footer.contents.versions.iter().map(move |cut| (epoch_of(*last), *cut)))
        })
        .flatten()
        .collect()
}

impl<D: Dir> ClaimedReadOnly<D> {
    pub fn dir(&self) -> &D {
        &self.dir
    }

    pub fn cell(&self) -> CellId {
        self.file.cell
    }

    pub fn bucket(&self) -> Option<&str> {
        self.file.bucket.as_deref()
    }

    pub fn token(&self) -> Option<u64> {
        self.file.token
    }

    pub fn kind(&self) -> Option<Kind> {
        self.file.kind
    }

    pub fn version(&self) -> Option<u64> {
        self.file.version
    }

    /// Computes metadata strictly in memory from a remote state (version cell or active Fast WAL
    /// cell) without reading or mutating the local WAL (board 16190, review 724 #4455, #4459).
    pub fn inspect_remote(
        &self,
        state: bucket_cell::State,
        durability: Option<crate::upload::InspectedDurability>,
    ) -> Result<InspectedMetadata, Error> {
        ensure!(state.cell == self.file.cell, "cell {} opened as {}", self.file.cell, state.cell);
        let capacity = state.capacity.unwrap_or(self.file.capacity);
        let committed = state.last_commit.map_or(0, epoch_of);
        let info = inspected_info(self.file.cell, capacity, &state.extents)?;
        let root = state.root.unwrap_or_default();
        let (disk_bytes, disk_charged) =
            self.dir.footprint().map_or((0, 0), |fp| (fp.bytes(), fp.charged()));
        Ok(InspectedMetadata {
            cell: self.file.cell,
            kind: self.file.kind,
            info,
            root,
            committed,
            versions: Default::default(),
            durability,
            disk_bytes,
            disk_charged,
            granted: 0,
        })
    }

    /// Recovers and authenticates the local WAL strictly read-only (zero disk writes, zero syncs,
    /// zero removes), rebases it in memory over `taken`, and returns metadata + pending upload
    /// bytes (board 16190, review 724 #4453, #4454, #4459, #4460).
    pub fn inspect_local(
        &self,
        mut state: bucket_cell::State,
        taken: &bucket_cell::TakenCell,
        keys: &Arc<Ring>,
        cold_uploaded: u64,
        published: bool,
    ) -> Result<InspectedMetadata, crate::upload::Failure> {
        if state.cell != self.file.cell {
            return Err(crate::upload::Failure::msg(format!(
                "cell {} opened as {}",
                self.file.cell, state.cell
            )));
        }
        let recovered = crate::wal::recover_read_only(&*self.dir, self.file.cell, None, keys)?;
        // Collect verified data lengths (including `Runs::Held` bytes) and double-check every
        // retained segment under `keys` before rebasing or applying any commit (#4454, #4460,
        // review 730 #4471, board 16456).
        let segment_sizes = recovered.verify_read_only(&*self.dir, self.file.cell, keys)?;
        let mut wal = Wal::of(recovered.start, recovered.segments);
        if wal.rebase(taken).is_err() {
            return Err(bucket_cell::Error::Diverged.into());
        }
        let mut pending_bytes = 0u64;
        // cladefs: its objects at the keys its head's paths give its epochs (doc-33, Keys).
        let paths = taken.head.paths;
        for (footer, number) in wal.segments() {
            state.apply_contents(footer.segment, footer.epoch, &footer.contents, paths);
            let seg_bytes = *segment_sizes
                .get(number)
                .with_context(|| format!("segment {number} missing verified size"))?;
            let own_bytes = footer.contents.own.iter().try_fold(0u64, |acc, &(_, len)| {
                acc.checked_add(len)
                    .with_context(|| format!("segment {number} own extent bytes overflow"))
            })?;
            pending_bytes = pending_bytes
                .checked_add(seg_bytes)
                .and_then(|total| total.checked_add(own_bytes))
                .context("inspected WAL pending bytes overflow")?;
        }
        if state.begun.is_some() {
            return Err(crate::upload::Failure::msg(format!(
                "cell {}'s log ends inside a commit",
                self.file.cell
            )));
        }
        let head = wal.head().or(state.last_commit);
        let committed = head.map_or(0, epoch_of);
        let capacity = state.capacity.unwrap_or(self.file.capacity);
        let info = inspected_info(self.file.cell, capacity, &state.extents)?;
        let root = state.root.unwrap_or_default();
        let (disk_bytes, disk_charged) =
            self.dir.footprint().map_or((0, 0), |fp| (fp.bytes(), fp.charged()));
        let durability = crate::upload::InspectedDurability {
            published,
            uploaded: cold_uploaded,
            pending_bytes,
            fsync: taken.head.level.unwrap_or(bucket_cell::layout::Fsync::Ordered),
            wal: taken.head.wal,
        };
        Ok(InspectedMetadata {
            cell: self.file.cell,
            kind: self.file.kind,
            info,
            root,
            committed,
            versions: crate::upload::Versions::combine(
                taken.head.versions.clone(),
                version_cuts(&wal)
                    .into_iter()
                    .filter(|(commit, _)| *commit > cold_uploaded)
                    .collect(),
            ),
            durability: Some(durability),
            disk_bytes,
            disk_charged,
            granted: 0,
        })
    }
}

fn inspected_info(
    cell: CellId,
    capacity: u64,
    extents: &bucket_cell::recovery::Extents,
) -> Result<Info, Error> {
    let holding = Holding::try_of(cell.id, extents.iter().map(|(&id, loc)| (id, loc.len)))?;
    let next_sequence = extents
        .keys()
        .filter(|id| id.cell == cell.id)
        .map(|id| id.sequence.saturating_add(1))
        .max()
        .unwrap_or(0);
    Ok(Space::new(capacity, holding).info(next_sequence, 0))
}

impl<D: Dir> LocalCell<D> {
    /// cladefs: makes a new cell directory in `dir`, which holds no cell, as `description`
    /// describes, its description naming `bucket`, the URL of the bucket its cell is kept in, if
    /// given ([`LocalCell::bucket`]), and `kind`, its cell's kind, if given ([`LocalCell::kind`],
    /// TASK-364); unmade until its maker says it is whole ([`LocalCell::made`]). The description is
    /// made last: until it is durable, the directory is no cell either. Its cell is the bucket's,
    /// which opening it takes ([`LocalCell::recover`]).
    pub fn make(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
    ) -> Result<(), Error> {
        Self::make_copy(dir, description, bucket, kind, None)
    }

    /// cladefs: makes a new cell's directory in `dir`, as [`LocalCell::make`] does, a copy of the
    /// version `version` of its cell, if given: its cell's state at the version, which nothing
    /// writes, as a cell at a version holds the version's (doc-18, TASK-476).
    pub fn make_copy(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        version: Option<u64>,
    ) -> Result<(), Error> {
        Self::make_with(dir, description, bucket, kind, version, |_| Ok(()))
    }

    /// cladefs: makes a new cell's directory in `dir` as [`LocalCell::make_copy`] does, `extra`
    /// writing what else it holds into its making first, before its description, made durable
    /// with it ([`Making`], board 7420).
    pub fn make_with(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        version: Option<u64>,
        extra: impl FnOnce(&mut Making<'_, D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        Self::make_described(dir, description, bucket, kind, (version, false, None), extra)
    }

    /// Like [`LocalCell::make_with`], writing `unmade_marker` into `UNMADE` through `dir` before
    /// syncing it (respecting [`crate::deferral`] with zero extra syncs; board 15718, review 437
    /// #2765, review 439 #2793) so abandoned unmade cleanup knows both that this directory owns a
    /// newly created/forked bucket child and which bucket head state it may retire.
    pub fn make_with_unmade_marker(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        version: Option<u64>,
        unmade_marker: &[u8],
        extra: impl FnOnce(&mut Making<'_, D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        Self::make_described(
            dir,
            description,
            bucket,
            kind,
            (version, false, Some(unmade_marker)),
            extra,
        )
    }

    /// cladefs: makes a new cell's directory in `dir`, as [`LocalCell::make_copy`] does, its
    /// description saying `version` and whether its cell is ephemeral, as `described` says;
    /// `extra` writes what else it holds first, before its description (TASK-698.2), into its
    /// making, which makes it durable with the description at once ([`Making`], board 7420).
    pub(super) fn make_described(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        (version, ephemeral, unmade_marker): (Option<u64>, bool, Option<&[u8]>),
        extra: impl FnOnce(&mut Making<'_, D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let Description { block_size, capacity, cell } = description;
        ensure!(
            block_size.is_power_of_two() && block_size as usize <= crate::framed::ALIGNMENT,
            "bad block size {block_size}"
        );
        ensure!(capacity >= block_size as u64, "the cell is smaller than a block");
        // cladefs: what a cell made takes, within its disk's allowance and its tenant's limits
        // (doc-22, TASK-539.8).
        let _pledge = dir.footprint().map(|footprint| footprint.admit_made()).transpose()?;
        dir.take().context("taking the cell directory")?;
        let made = || -> Result<(), Error> {
            create_cell_dirs(dir, cell.id)?;
            let unmade = dir.create(UNMADE, false)?;
            if let Some(marker) = unmade_marker {
                unmade.write_at(marker, 0)?;
            }
            unmade.sync()?;
            // Unmade from here on, durably: what follows is synced at once, its description too.
            let mut making = Making::new(dir);
            extra(&mut making)?;
            let file = dir.create(DESCRIPTION, false)?;
            let bucket = bucket.map(str::to_owned);
            let described = CellFile {
                block_size,
                cell,
                bucket,
                capacity,
                token: None,
                forced: None,
                forced_after: None,
                writer_copies: Vec::new(),
                kind,
                version,
                ephemeral,
            };
            let text = described.text_for_storage(crate::layout::storage_for_dir(dir))?;
            file.write_at(text.as_bytes(), 0)?;
            making.file(DESCRIPTION, file);
            making.dir_entries("");
            making.sync()?;
            dir.barrier()?;
            Ok(())
        };
        let made = made();
        dir.let_go();
        made
    }

    /// cladefs: the cell is whole, as its maker made it: the file saying it is not goes, durably
    /// ([`UNMADE`], TASK-196). Its next openings open it.
    pub fn made(&self) -> Result<(), Error> {
        match self.dir.remove(UNMADE) {
            Err(err) if !not_found(&err) => return Err(err.into()),
            _ => {}
        }
        self.dir.sync_dir("")?;
        Ok(self.dir.barrier()?)
    }

    /// cladefs: places this already-open cell at `token` through its held directory lock
    /// (review 869 finding 5100), returning the written [`crate::LiveCellMeta`].
    pub fn place_token(&self, token: u64, force: bool) -> Result<crate::LiveCellMeta, Error> {
        crate::host::place_meta(self.dir.as_ref(), token, force)
    }

    /// cladefs: makes a new cell in `dir` as [`LocalCell::make`] does, whole, kept nowhere, and
    /// opens it: one whose cell the bucket holds nothing of ([`Opening::new`]), as the cell's own
    /// tests' are.
    #[cfg(any(test, feature = "unkept"))]
    pub fn create(dir: D, description: Description, options: Options) -> Result<Self, Error> {
        Self::make(&dir, description, None, None)?;
        let cell = Self::recover_unmade(dir)?.open(options, Opening::new(description.cell))?;
        cell.made()?;
        Ok(cell)
    }

    /// cladefs: opens the cell in `dir`, whose cell the bucket holds nothing of
    /// ([`Opening::new`]), as the cell's own tests' is: refused if its write-ahead log had
    /// anything acknowledged.
    #[cfg(any(test, feature = "unkept"))]
    pub fn open(dir: D, options: Options) -> Result<Self, Error> {
        let recovering = Self::recover(dir)?;
        let cell = recovering.cell();
        recovering.open(options, Opening::new(cell))
    }

    /// Takes the cell in `dir` for this process ([`Dir::take`]), and claims it for an opening
    /// ([`Dir::claim`]), and recovers its write-ahead log ([`crate::wal`]), to be opened as the
    /// bucket holds its cell ([`Recovering::open`]). Fails while another process has it open, or
    /// this one; and with [`Unmade`] if its maker never made it whole (TASK-196).
    pub fn recover(dir: D) -> Result<Recovering<D>, Error> {
        match dir.open(UNMADE, false) {
            // cladefs: unmade on the disk, but whole here, its durability deferred (board 7420).
            Ok(_) if dir.made_deferred() => {}
            Ok(_) => return Err(Unmade.into()),
            Err(err) if not_found(&err) => {}
            Err(err) => return Err(err.into()),
        }
        Self::recover_unmade(dir)
    }

    /// Recovers the cell in `dir` as [`LocalCell::recover`] does, unmade or not: its maker's
    /// Reads only the cell's description file without claiming the directory or parsing its local
    /// WAL, returning its `(CellId, bucket_url)` (doc-29, Hotbed review 118).
    pub fn peek_bucket(dir: &D) -> Result<(CellId, Option<String>), Error> {
        let file = dir.open(DESCRIPTION, false).context("opening the cell's description")?;
        let text = String::from_utf8(read_file(&file, crate::MAX_DESCRIPTION_BYTES)?)
            .context("reading the description")?;
        let parsed = CellFile::parse(&text)?;
        Ok((parsed.cell, parsed.bucket))
    }

    /// Claims `dir` strictly read-only for metadata inspection, reading ONLY its description file
    /// without parsing or mutating the local WAL (board 16190, review 724 #4455). Fails with
    /// [`Unmade`] if its maker never made it whole, or if the cell is ephemeral.
    pub fn claim_read_only(dir: D) -> Result<ClaimedReadOnly<D>, Error> {
        match dir.open(UNMADE, false) {
            Ok(_) if dir.made_deferred() => {}
            Ok(_) => return Err(Unmade.into()),
            Err(err) if not_found(&err) => {}
            Err(err) => return Err(err.into()),
        }
        dir.take().context("taking the cell directory")?;
        let dir = Arc::new(dir);
        let taken = Arc::new(TakenDir(dir.clone()));
        dir.claim().context("taking the cell directory")?;
        let claim = Claim(dir.clone());
        let file = {
            let file = dir.open(DESCRIPTION, false).context("opening the cell's description")?;
            let text = String::from_utf8(read_file(&file, crate::MAX_DESCRIPTION_BYTES)?)
                .context("reading the description")?;
            CellFile::parse(&text)?
        };
        ensure!(
            !file.ephemeral,
            "ephemeral cells are opened via open_ephemeral, not read-only inspect"
        );
        Ok(ClaimedReadOnly { dir, _taken: taken, _claim: claim, file })
    }

    /// opening.
    pub fn recover_unmade(dir: D) -> Result<Recovering<D>, Error> {
        dir.take().context("taking the cell directory")?;
        let dir = Arc::new(dir);
        // Dropped, as an opening that fails drops them, they let the directory go.
        let taken = Arc::new(TakenDir(dir.clone()));
        dir.claim().context("taking the cell directory")?;
        let claim = Claim(dir.clone());
        let file = {
            let file = dir.open(DESCRIPTION, false).context("opening the cell's description")?;
            let text = String::from_utf8(read_file(&file, crate::MAX_DESCRIPTION_BYTES)?)
                .context("reading the description")?;
            CellFile::parse(&text)?
        };
        // cladefs: an ephemeral cell's checkpoint cut short finished first (TASK-698.2, board 6905).
        let ephemeral =
            if file.ephemeral { Some(ephemeral::settle(&*dir, file.cell)?) } else { None };
        let wal = crate::wal::recover(&*dir, file.cell, ephemeral)?;
        Ok(Recovering { dir, taken, claim, file, wal, bucket_ratchet: None })
    }
}
