// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Commits, relocation, sealing and closing segments.

use super::*;

impl<D: Dir> LocalCell<D> {
    /// Commits what was written and freed since the last commit, and `root`, if given, as the
    /// cell's root, durably: a barrier, after which the cell recovers at least this. It seals
    /// the extents written before it.
    pub async fn commit(&self, root: Option<&[u8]>) -> Result<(), Error> {
        self.commit_ordered(root).await?;
        self.flush().await
    }

    /// cladefs: commits as [`LocalCell::commit`] does, but without waiting for durability: a
    /// barrier, which orders what came before it before what comes after, and seals the extents
    /// written before it. A crash keeps a prefix of the commits, which [`LocalCell::flush`] makes
    /// durable in order: doc-4's `COMMIT` without `COMMIT_UPLOADED`.
    pub async fn commit_ordered(&self, root: Option<&[u8]>) -> Result<(), Error> {
        let committing = self.acquire_committing().await?;
        self.commit_locked(&committing, root, None).await
    }

    /// Like [`LocalCell::commit_ordered`], atomically setting the cell's durable capacity to
    /// `capacity` in the same commit as `root` (board 15661, hotbed review 429 #2689). Only
    /// commits calling this method alter capacity; unrelated root commits never consume a staged
    /// headroom guard.
    pub async fn commit_ordered_with_capacity(
        &self,
        root: Option<&[u8]>,
        capacity: u64,
    ) -> Result<(), Error> {
        let committing = self.acquire_committing().await?;
        self.commit_locked(&committing, root, Some(capacity)).await
    }

    /// Writes `slices` at offset 0 of `extent` and immediately orders a commit setting `root`
    /// (and optional `capacity`), holding `committing` and the write gate across both steps so no
    /// concurrent writer can interleave on `extent`.
    ///
    /// When `extent` was not already open before this call (`exact_plaintext == true`), the bytes
    /// sealed into `extent` for `epoch` are guaranteed to match `slices` byte-for-byte, letting
    /// the caller feed `slices` directly into the host-shared POSIX WAL without reading and
    /// decrypting `extent` back from `LocalCell`.
    pub async fn write_and_commit_ordered(
        &self,
        extent: ExtentId,
        slices: &[&[u8]],
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<WriteCommitResult, (WriteCommitPhase, Error)> {
        let (res, behind) =
            self.write_and_commit_ordered_deferred(extent, slices, root, capacity).await?;
        if let Some(behind) = behind {
            behind.run().await;
        }
        Ok(res)
    }

    /// Like [`LocalCell::write_and_commit_ordered`], but returns any page-cache [`WriteBehind`]
    /// work so callers (such as `OpenCell`) can finish WAL sync and wake the guest before waiting
    /// on raw-segment write-back.
    pub async fn write_and_commit_ordered_deferred(
        &self,
        extent: ExtentId,
        slices: &[&[u8]],
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<(WriteCommitResult, Option<WriteBehind<D::File>>), (WriteCommitPhase, Error)> {
        const MAX_WRITE_PIECE: u64 = 2 << 20;
        let len: u64 = slices
            .iter()
            .try_fold(0u64, |acc, s| acc.checked_add(s.len() as u64))
            .ok_or_else(|| (WriteCommitPhase::Write, anyhow!("write length overflow")))?;
        if !rules().commit_waits_for_writes {
            let fill = |at: u64, buf: &mut [u8]| copy_slices_at(slices, at as usize, buf);
            self.write_with(extent, 0, len, len.min(MAX_WRITE_PIECE) as usize, fill)
                .await
                .map_err(|err| (WriteCommitPhase::Write, err))?;
            let committing =
                self.acquire_committing().await.map_err(|err| (WriteCommitPhase::Commit, err))?;
            self.commit_locked(&committing, root, capacity)
                .await
                .map_err(|err| (WriteCommitPhase::Commit, err))?;
            let epoch = self.last_commit().map_err(|err| (WriteCommitPhase::Commit, err))?;
            return Ok((WriteCommitResult { epoch, exact_plaintext: false }, None));
        }
        self.check_io(0, len).map_err(|err| (WriteCommitPhase::Write, err))?;
        if extent.cell != self.cell.id {
            return Err((WriteCommitPhase::Write, anyhow!(OtherCell(extent))));
        }
        if extent.sequence == u64::MAX {
            return Err((WriteCommitPhase::Write, anyhow!(LastSequence(extent))));
        }
        let committing =
            self.acquire_committing().await.map_err(|err| (WriteCommitPhase::Commit, err))?;
        let writing = {
            let mut locked =
                self.writable().map_err(|err| (WriteCommitPhase::Write, err))?.into_locked();
            locked.gate.hold();
            locked.gate.is_writing()
        };
        let held = HeldWrites(Some(self));
        if writing {
            drop(self.lock_when(|state| !state.gate.is_writing()).await);
        }
        // Run `begin_write_locked` + `write_in_place` + `finish_in_state` + `commit_in` inside ONE
        // `blocking_async` scope (still dropping `self.state` around `write_in_place`) to avoid
        // repeated `block_in_place` transitions on every commit.
        let piece = (len.min(MAX_WRITE_PIECE) / SECTOR).max(1) * SECTOR;
        let out = host_fs::blocking_async(
            || -> Result<(WriteCommitResult, Option<WriteBehind<D::File>>), (WriteCommitPhase, Error)> {
                let (was_open, write) = {
                    let state = Writable::rechecked(self.lock(), self.cell)
                        .map_err(|err| (WriteCommitPhase::Write, err))?;
                    let was_open = state.uncommitted.is_open(extent);
                    let write = self
                        .begin_write_locked(state, extent, 0, len)
                        .map_err(|err| (WriteCommitPhase::Write, err))?;
                    (was_open, write)
                };
                let need = len.min(piece) as usize;
                let mut run = |scratch: &mut [u8]| -> Result<(), Error> {
                    let mut at = 0;
                    while at < len {
                        let buf = &mut scratch[..(len - at).min(piece) as usize];
                        copy_slices_at(slices, at as usize, buf);
                        write.write_in_place(buf, at)?;
                        at += buf.len() as u64;
                    }
                    Ok(())
                };
                if let Err(write_err) = self.with_write_scratch(need, &mut run) {
                    // Drop `write` before locking `state` so `abandon_write` releases `gate.pass()`
                    // and segment/space reservations without deadlocking, then remove an empty
                    // `Packing::Segment` opening we just created so retries leave `uncommitted`
                    // clean (review 1019 #5626).
                    drop(write);
                    let mut state = self.lock();
                    if !was_open
                        && state.extents.get(&extent).is_none()
                        && matches!(state.uncommitted.packing(extent), Some(Packing::Segment))
                    {
                        let removed = state.uncommitted.remove(extent);
                        debug_assert!(matches!(removed, Some((Packing::Segment, _))));
                    }
                    state.gate.release();
                    held.kept();
                    self.idle.notify(usize::MAX);
                    return Err((WriteCommitPhase::Write, write_err));
                }
                let mut state = Writable::rechecked(self.lock(), self.cell)
                    .map_err(|err| (WriteCommitPhase::Commit, err))?;
                let behind = write.finish_in_state(&mut state);
                let effective_capacity = match capacity {
                    Some(target) => {
                        let block_size = self.block_size as u64;
                        if target < block_size {
                            return Err((
                                WriteCommitPhase::Commit,
                                anyhow!("a capacity of {target} is less than a block"),
                            ));
                        }
                        target
                    }
                    None => state.space.capacity(),
                };
                state
                    .space
                    .check_capacity(effective_capacity)
                    .map_err(|err| (WriteCommitPhase::Commit, err.into()))?;
                let committed = self.commit_in(&mut state, root, capacity);
                if let Err(error) = &committed
                    && !is_transient_io(error)
                {
                    state.fail(error);
                }
                committed
                    .context("committing the extent store")
                    .map_err(|err| (WriteCommitPhase::Commit, err))?;
                let epoch = state.epoch;
                state.gate.release();
                held.kept();
                self.idle.notify(usize::MAX);
                Ok((
                    WriteCommitResult { epoch, exact_plaintext: !was_open },
                    behind.map(WriteBehind),
                ))
            },
        )
        .await;
        drop(committing);
        out
    }

    /// Flushes any requeued WAL backlog, acquires `committing`, re-verifies that no intervening
    /// commit requeued the WAL, and checks framing/durable-sync backpressure while holding
    /// `committing` so queued waiters cannot bypass backpressure limits
    /// (board 15015, review 245, review 255 #1392, review 256 #1398/#1399).
    pub(super) async fn acquire_committing(&self) -> Result<AsyncMutexGuard<'_, ()>, Error> {
        loop {
            if self.durability.with(Mutex::lock).requeued() {
                self.flush().await?;
            }
            let committing = self.committing.lock().await;
            if self.durability.with(Mutex::lock).requeued() {
                drop(committing);
                continue;
            }
            if self.needs_framing_backpressure_check() {
                host_fs::blocking_async(|| self.check_framing_backpressure()).await?;
            }
            return Ok(committing);
        }
    }

    /// Fast in-memory check for whether framing retry backpressure requires a blocking retry kick.
    fn needs_framing_backpressure_check(&self) -> bool {
        let state = self.lock();
        state.framing.has_retry_backlog()
            && state.segments.framings().len() >= MAX_PENDING_DURABLE_SEGMENTS
    }

    /// Rejects new commits with the underlying transient OS error when framing or durable segment
    /// syncing is backed up past `MAX_PENDING_DURABLE_SEGMENTS`, bounding queued raw/framed FDs
    /// and memory (review 255 #1392, review 256 #1397/#1399).
    fn check_framing_backpressure(&self) -> Result<(), Error> {
        let mut state = self.lock();
        if state.framing.has_retry_backlog()
            && state.segments.framings().len() >= MAX_PENDING_DURABLE_SEGMENTS
        {
            // Deferred error is already captured in `frame_requeued` / `sync_requeued` and
            // surfaced below if still backed up.
            let _ = self.kick_framing(&mut state);
            if state.framing.has_retry_backlog()
                && state.segments.framings().len() >= MAX_PENDING_DURABLE_SEGMENTS
                && let Some(err) = state.framing.retry_error()
            {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Commits, as [`LocalCell::commit_ordered`] does, holding `committing`.
    async fn commit_locked(
        &self,
        committing: &AsyncMutexGuard<'_, ()>,
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<(), Error> {
        let mut state = self.between_writes(committing).await?;
        let effective_capacity = match capacity {
            Some(target) => {
                let block_size = self.block_size as u64;
                ensure!(target >= block_size, "a capacity of {target} is less than a block");
                target
            }
            None => state.space.capacity(),
        };
        // Refuse any commit (including an unrelated commit while `stage_capacity_growth` holds
        // temporary in-memory headroom) that would durably persist extents exceeding the commit's
        // durable capacity (hotbed review 432 #2702).
        state.space.check_capacity(effective_capacity)?;
        // Transient host I/O/resource failures in `commit_in` leave `state` consistent and
        // retryable (board 15015, hotbed question 666); non-transient failures fail the cell.
        let committed = crate::upload::blocking(|| self.commit_in(&mut state, root, capacity));
        if let Err(error) = &committed
            && !is_transient_io(error)
        {
            state.fail(error);
        }
        committed.context("committing the extent store")
    }

    /// The state, to change, for a commit, holding `_committing`, once the writes in progress are
    /// done: a commit includes them, which may be to extents it seals, what they write in them,
    /// not after; and it closes the segments filled since the last commit, which they may write
    /// to. New ones wait for it, checked again after (TASK-83).
    pub(super) async fn between_writes(
        &self,
        committing: &AsyncMutexGuard<'_, ()>,
    ) -> Result<Writable<'_, D::File>, Error> {
        self.between_writes_if(committing, |_| true).await
    }

    /// The state, to change, as [`LocalCell::between_writes`] gives it, but waiting for the writes
    /// in progress only if `waits` says so of the state, looked at with new writes held back:
    /// otherwise with those in progress going on (`LocalCell::set_capacity`, board 14725).
    pub(super) async fn between_writes_if(
        &self,
        _committing: &AsyncMutexGuard<'_, ()>,
        waits: impl Fn(&State<D::File>) -> bool,
    ) -> Result<Writable<'_, D::File>, Error> {
        Ok(match rules().commit_waits_for_writes {
            true => {
                // Held, then let go of before any await: a future holding the state is no task's
                // to send. New writes wait on the gate meanwhile, and no other commit runs.
                let writing = {
                    let mut locked = self.writable()?.into_locked();
                    locked.gate.hold();
                    locked.gate.is_writing() && waits(&locked)
                };
                let mut locked = match writing {
                    true => self.lock_holding_writes(|state| state.gate.is_writing()).await,
                    false => self.lock(),
                };
                locked.gate.release();
                self.idle.notify(usize::MAX);
                Writable::rechecked(locked, self.cell)?
            }
            false => self.writable()?,
        })
    }

    /// cladefs: relocates `relocating`, extents its writer read from the cell's own segments in
    /// the bucket, sparse, into its open segment, in a commit of its own (doc-27, Writers
    /// compact): a relocation, which the uploader uploads, and the bucket acknowledges, as any
    /// commit. The guest asks for nothing and sees nothing: no root set, nothing freed, no
    /// sequence number minted, and the extents it has open stay open, its frees since its last
    /// commit for its next, which a relocation's commit neither seals nor makes (a seal would
    /// refuse its next write to them). Those of `relocating` the cell holds no more where they
    /// were read, freed or relocated since, are passed over. Durable once it returns, as a commit
    /// ([`LocalCell::commit`]) is. Returns the bytes it relocated: none, and no commit, if it
    /// relocated none.
    ///
    /// A relocation is optional (doc-27): it changes nothing of the guest's segments' life, and
    /// nothing it fails at fails the cell. It fills no segment, relocating only what the open one
    /// has room for, and closes none, so that the guest's next commit seals in place what the
    /// guest wrote in one run (TASK-92.41): while the guest has filled one since its last commit,
    /// or a run of an extent it has open ends where the copy would go, which the guest's next
    /// write to it goes on with, it relocates nothing. A copy that fails is dead space, as a write dropped is; what it
    /// copied before is committed, and it fails, saying so.
    /// Refused, the cell unchanged, unless each one's bytes are as many as where it was read holds.
    pub async fn relocate(&self, relocating: Vec<Relocating>) -> Result<Relocated, Error> {
        for Relocating { extent, from, data } in &relocating {
            let read = data.len() as u64;
            ensure!(read == from.len, "{extent:?} relocated with {read} bytes of {}", from.len);
        }
        // cladefs: within its disk's allowance and its tenant's limits, as a guest's write is,
        // room left for what the cell's own work adds for it (doc-22; Codex's review of
        // fa1912379): refused, it relocates nothing, held until its copies land.
        let bytes = relocating.iter().map(|relocating| relocating.from.len).sum();
        let _pledge =
            self.dir.footprint().map(|footprint| footprint.admit(bytes, 0)).transpose()?;
        let (relocated, failed) = {
            let committing = self.acquire_committing().await?;
            let mut state = self.between_writes(&committing).await?;
            // Its commit's record on, the state runs ahead of the files, as a commit's does.
            let relocated = crate::upload::blocking(|| {
                state.failing(|state| self.relocate_in(state, relocating))
            });
            relocated.context("relocating the extent store's extents")?
        };
        // Durable, as the uploader takes only what is.
        if relocated.commit.is_some() {
            self.flush().await?;
        }
        match failed {
            Some(failed) => Err(failed.context(PartlyRelocated(relocated))),
            None => Ok(relocated),
        }
    }

    /// cladefs: the steps of a relocation's commit ([`LocalCell::relocate`]): each extent the cell
    /// holds still where it was read, copied into one run of the open segment, then the commit,
    /// which names them there, its root unchanged.
    fn relocate_in(
        &self,
        state: &mut State<D::File>,
        relocating: Vec<Relocating>,
    ) -> Result<(Relocated, Option<Error>), Error> {
        if state.segments.has_full() || self.run_goes_on(state) {
            return Ok((Relocated::default(), None));
        }
        let (mut changes, mut relocated, mut failed) = (Vec::new(), 0, None);
        for Relocating { extent, from, data } in relocating {
            let held = match state.life(extent) {
                Life::Held(entry) => entry.into_cow().data == Data::Bucket(from.clone()),
                Life::Open(_) | Life::Kept(_) | Life::Spent | Life::Unknown => false,
            };
            if !held {
                continue;
            }
            if !state.segments.fits(from.len, self.options.segment_limit()) {
                break;
            }
            let mut aligned = Aligned::new(data.len());
            let copied = data.copy_into(aligned.as_mut_slice());
            debug_assert_eq!(copied, data.len());
            let piece = match self.copy_relocated(state, &aligned) {
                Ok(piece) => piece,
                Err(error) => {
                    failed = Some(error.context(format!("relocating {extent:?}")));
                    break;
                }
            };
            changes.push(Change::Move { extent, pieces: vec![piece] });
            let data = Data::Pieces(vec![piece]);
            state.segments.place(extent, &data);
            state.extents.place(&extent, data);
            relocated += from.len;
        }
        if changes.is_empty() {
            return Ok((Relocated::default(), failed));
        }
        let epoch = state.epoch + 1;
        state.trim_kept(epoch);
        let next_sequence = state.next_sequence;
        let records = state.segments.record_moves(
            epoch,
            &changes,
            &state.extents,
            next_sequence,
            relocated,
        )?;
        let bucket_seg = state.segments.next_bucket_segment();
        let records =
            records.into_iter().map(|(seg, contents)| (seg, bucket_seg, contents)).collect();
        self.queue_flush(state, epoch, records, Vec::new());
        Ok((Relocated { bytes: relocated, commit: Some(epoch) }, failed))
    }

    /// cladefs: whether an extent the guest has open ends its run at the open segment's end, where
    /// its next write goes on with it, joining it (`Piece::joined`, TASK-92.1): a relocation's
    /// copy there would split it, and the guest's next commit copy the extent out (the verifying
    /// review of 8cf431e95). A relocation yields to it, as it is optional.
    pub(super) fn run_goes_on(&self, state: &State<D::File>) -> bool {
        let open = state.segments.open_segment();
        let end = state.segments.len(open);
        let ends_there = |extent: ExtentId| match state.extents.get(&extent).and_then(Entry::own) {
            Some(Extent { data: Data::Pieces(pieces), .. }) => {
                pieces.iter().any(|piece| piece.segment == open && piece.offset + piece.len == end)
            }
            _ => false,
        };
        state.uncommitted.open_extents().into_iter().any(ends_there)
    }

    /// cladefs: copies `data`, an extent's whole, a relocation's, into one run of the open
    /// segment, which has room for it ([`LocalCell::relocate`]): returns the run. A write that
    /// fails leaves dead space where it went, as a write dropped does, which the cell's writer
    /// wasted until the next commit (TASK-79.2).
    fn copy_relocated(&self, state: &mut State<D::File>, data: &Aligned) -> Result<Piece, Error> {
        let len = data.as_slice().len() as u64;
        let open = state.segments.open_segment();
        let (file, at) = state.segments.append(len)?;
        let piece = Piece { segment: open, offset: at, extent_offset: 0, len };
        // A test's: the copy's write failing, as a disk's would.
        let write = || -> Result<(), Error> {
            failpoint!("relocate::write");
            Ok(file.write_at(data.as_slice(), at)?)
        };
        if let Err(error) = write() {
            state.segments.let_go(&piece);
            state.uncommitted.let_go(len);
            return Err(error.into());
        }
        state.segments.appended(open, at, len);
        written::wrote(written::Kind::Relocated, data.as_slice().len());
        self.see_ahead(state);
        Ok(piece)
    }

    /// The steps of the next commit, which sets `root`, if any, in their order: each takes what
    /// those before it leave.
    /// cladefs: its seal, and what it writes of it, each in a span of its own, `commit.seal` and
    /// `commit.write` (`bucket_cell::trace`, TASK-258).
    /// cladefs: the steps of a version's commit ([`LocalCell::commit_version`]): one recording the
    /// version `cut` and nothing of the guest's, which closes the open segment, the version at its
    /// end; what the guest has open written in it is copied out by the commit that seals it, as
    /// after any closing between commits.
    pub(super) fn cut_in(
        &self,
        state: &mut State<D::File>,
        cut: NewVersion,
        explicit_capacity: Option<u64>,
    ) -> Result<(), Error> {
        if let Some(target) = explicit_capacity {
            let block_size = self.block_size as u64;
            ensure!(target >= block_size, "a capacity of {target} is less than a block");
            state.space.check_capacity(target)?;
        }
        // Reserve the next open segment on disk BEFORE mutating any cut/window/capacity state so
        // a transient OS error creating it leaves the cell completely untouched (review 245).
        let prepared = state.segments.prepare_next(&*self.dir)?;
        let epoch = state.epoch + 1;
        state.trim_kept(epoch);
        state.segments.close_for_version(cut);
        let next_sequence = state.next_sequence;
        // A capacity set since the last commit, or explicitly replayed in the same version commit
        // (review 899 #5304).
        let mut capacity = state.uncommitted.take_capacity();
        if let Some(target) = explicit_capacity {
            state.space.set_capacity(target);
            if let Some(granted) = state.granted.as_mut() {
                granted.ceiling = granted.ceiling.min(target);
            }
            Self::regrant(state);
            state.space.clear_staged_capacity(None);
            capacity = Some(target);
        }
        let records = state.segments.record_cut(epoch, capacity, &state.extents, next_sequence)?;
        self.committed(state, epoch, records, Some(prepared))
    }

    fn commit_in(
        &self,
        state: &mut State<D::File>,
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<(), Error> {
        let epoch = state.epoch + 1;
        let seal = trace::Span::start("commit.seal");
        seal.run(|| self.seal_open(state, &seal))?;
        drop(seal);
        let write = trace::Span::start("commit.write");
        write.set_count(trace::COMMIT, epoch);
        write.run(|| self.write_commit(state, epoch, root, capacity))
    }

    /// Writes commit `epoch`, which sets `root`, if any, its open extents sealed: lets go of the
    /// frees the uploader needs no more, records it in the open segment, and queues its flush.
    fn write_commit(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
        root: Option<&[u8]>,
        explicit_capacity: Option<u64>,
    ) -> Result<(), Error> {
        if let Some(target) = explicit_capacity {
            state.space.check_capacity(target)?;
        }
        let (changes, mut capacity) = (state.uncommitted.take(), state.uncommitted.take_capacity());
        // cladefs: the frees it makes are its, by its number, from now on: kept as freed by a
        // commit to come until one makes them, whichever commits come between (a relocation's,
        // doc-27).
        for change in &changes {
            if let Change::Free(extent) = *change {
                state.kept.freed_by(extent, epoch);
            }
        }
        state.trim_kept(epoch);
        if let Some(target) = explicit_capacity {
            capacity = Some(target);
        }
        self.count_open(state);
        // The open segment's footer records them, before the segment closes; cladefs: and its log,
        // unless it closes with them (TASK-165.9).
        let changed = (root, capacity);
        let records =
            state.segments.record(epoch, &changes, changed, &state.extents, state.next_sequence)?;
        if let Some(root) = root {
            state.root = root.to_vec();
        }
        if let Some(target) = explicit_capacity {
            state.space.set_capacity(target);
            if let Some(granted) = state.granted.as_mut() {
                granted.ceiling = granted.ceiling.min(target);
            }
            Self::regrant(state);
            state.space.clear_staged_capacity(None);
        }
        self.committed(state, epoch, records, None)
    }

    /// cladefs: what follows commit `epoch`, whose contents are `records`, by the segments it
    /// spans, in the state: the segments filled since the last commit closed and framed, which it
    /// sealed in, the open segment closed if it is due, the segments it let go of, and what its
    /// flush makes durable, queued. When `prepared` is `Some` (version cuts), closing uses that
    /// already-prepared successor infallibly; otherwise a transient OS error creating the next
    /// open segment defers rotation (`want_close`) rather than failing the commit or cell
    /// (board 15015, review 245).
    pub(super) fn committed(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
        records: Vec<(SegmentId, Contents)>,
        prepared: Option<PreparedOpen<D::File>>,
    ) -> Result<(), Error> {
        // cladefs: with the rule off, the segments the last commit closed are framed only now, by a
        // commit that may never come (TASK-150.2).
        let mut closed = std::mem::take(&mut state.deferred);
        let mut closed_bucket_segs: Vec<(SegmentId, u64)> = Vec::new();
        // cladefs: those filled since the last commit, in the order they filled, before the open
        // one, as the chain stamps them (TASK-92.41).
        for unframed in state.segments.close_full(epoch, state.next_sequence) {
            closed_bucket_segs.push((unframed.number(), unframed.footer.segment));
            self.enqueue(state, &unframed);
            match rules().framings_end_themselves {
                true => closed.push(unframed),
                false => state.deferred.push(unframed),
            }
        }
        // cladefs: framed together, made durable together once framed (TASK-310), whether or not
        // the open segment's closing fails.
        let due = match prepared {
            Some(prepared) => {
                let unframed =
                    state.segments.close_with_prepared(prepared, epoch, state.next_sequence);
                self.enqueue(state, &unframed);
                closed_bucket_segs.push((unframed.number(), unframed.footer.segment));
                closed.push(unframed);
                Ok(())
            }
            None => match self.close_if_due(state, epoch) {
                Ok(Some(unframed)) => {
                    closed_bucket_segs.push((unframed.number(), unframed.footer.segment));
                    closed.push(unframed);
                    Ok(())
                }
                Ok(None) => Ok(()),
                Err(err) if is_transient_io(&err) => {
                    // `Segments::close` changed nothing on error; keep the open segment open for
                    // this commit and retry closing it on the next commit (board 15015).
                    log::warn!(
                        "extent store: deferring segment close after commit {epoch}: {err:#}"
                    );
                    state.segments.want_close();
                    Ok(())
                }
                Err(err) => Err(err),
            },
        };
        let open_bucket_seg = state.segments.next_bucket_segment();
        let records: Vec<(SegmentId, u64, Contents)> = records
            .into_iter()
            .map(|(seg, contents)| {
                let bucket_seg = closed_bucket_segs
                    .iter()
                    .find(|&&(id, _)| id == seg)
                    .map_or(open_bucket_seg, |&(_, bs)| bs);
                (seg, bucket_seg, contents)
            })
            .collect();
        self.frame_behind(state, closed);
        due?;
        let Unreferenced { doomed } = state.unreferenced.take();
        self.queue_flush(state, epoch, records, doomed);
        Ok(())
    }

    /// cladefs: commit `epoch`, whose contents are `records`, by the segments it spans, is the
    /// cell's from now on, its flush queued, which makes it durable, then removes `doomed`, the
    /// files it makes unreferenced ([`LocalCell::committed`]).
    fn queue_flush(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
        records: Vec<(SegmentId, u64, Contents)>,
        doomed: Vec<String>,
    ) {
        // What its flush syncs, after the closing, whose directories its flush must sync: the
        // next segment's raw file's and log's entries durable before a commit made in it.
        let mut syncs = Syncs::default();
        state.own_files.take_syncs(&mut syncs);
        let entries = state.segments.take_syncs(&mut syncs);
        // The segments none of its extents' data is in any more, acknowledged in the bucket: their
        // files go into the host's cache once it is durable (TASK-165.8).
        let leaving = (state.segments.reap().into_iter())
            .map(|(number, key)| (segment_path(number), key))
            .collect();
        state.epoch = epoch;
        // cladefs: what it sealed, which its flush may hold in its log's records: its footprint's
        // reserve covers it until then (doc-22, board 14868).
        if let Some(footprint) = self.dir.footprint() {
            footprint.unflushed(sealed_bytes(&records), true);
        }
        self.update_ephemeral_checkpoint_reserve(state);
        // Queued while the state is locked, so that commits queue in their order.
        let pending = Pending { syncs, records, doomed, leaving, entries };
        self.durability.with(Mutex::lock).push(epoch, pending);
        self.ordered.notify(usize::MAX);
    }

    /// Seals the extents open, as a commit does, each in one run, or a file of its own if large
    /// (doc-7, Segments); cladefs: saying on `span` how many, and the bytes it copied.
    ///
    /// Own-extent seals and `segment.sealed` placements are staged and only committed into `state`
    /// once every open extent in the batch succeeds, so a transient failure on a later extent
    /// leaves earlier extents cleanly writable and re-framable on retry (board 15015, review 245).
    fn seal_open(&self, state: &mut State<D::File>, span: &trace::Span) -> Result<(), Error> {
        let sealing = state.uncommitted.open_extents();
        // cladefs: what sealing copied, which the commit's flush syncs: said once past 8 MiB, which
        // the flush of cladefsd's turn writes at once (TASK-221).
        let (mut copies, mut copied, mut largest) = (0u64, 0u64, 0u64);
        let (mut sealed_new, mut sealed_new_bytes) = (0u64, 0u64);
        // cladefs: why it copies what it copies, with CLADEFS_SEAL_STATS set (TASK-92.41).
        let mut why = seals::enabled().then(seals::Sealing::default);
        let mut staged = StagedSeal::default();
        for &extent in &sealing {
            if let Some(why) = &mut why
                && let Some((sealed, len, pieces)) = self.why_sealed(state, extent)
            {
                why.sealed(sealed, len, pieces);
            }
            let extent_len =
                state.extents.get(&extent).and_then(Entry::own).map_or(0, |entry| entry.len);
            let bytes = match self.seal(state, extent, &mut staged) {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.abort_staged_seal(staged);
                    return Err(err);
                }
            };
            if bytes > 0 {
                copies += 1;
                copied += bytes;
                largest = largest.max(bytes);
            } else if extent_len > 0 {
                sealed_new += 1;
                sealed_new_bytes += extent_len;
            }
        }
        // Phase 2: finalize deferred in-place seals (hard-link first, then write framing tail and
        // fallibly write back dirty pages; if `Dir::link` is unsupported, fall back to a copy that
        // writes back and closes immediately so `raw_path` stays intact on failure and at most one
        // extra FD is open at a time; review 250 #1337/#1338, review 256 #1395/#1396).
        let mut finalized_in_place: Vec<Option<FinalizedInPlace<D::File>>> =
            std::iter::repeat_with(|| None).take(staged.own.len()).collect();
        let mut linked_in_place: Vec<String> = Vec::new();
        let mut tail_touched: Vec<(ExtentId, u64, u64)> = Vec::new();
        for (i, item) in staged.own.iter().enumerate() {
            let StagedOwn::InPlaceFromRaw { extent, raw, parts, tail, end, raw_path, path } = item
            else {
                continue;
            };
            let result = match self.link_fresh_own(raw_path, path) {
                Ok(()) => {
                    linked_in_place.push(path.clone());
                    let file = raw.file().clone();
                    tail_touched.push((*extent, *end, tail.len() as u64));
                    file.write_at(tail, *end)
                        .and_then(|()| file.write_back(0, *end + tail.len() as u64))
                        .map_err(Error::new)
                        .map(|()| {
                            written::wrote(written::Kind::Own, tail.len());
                            // Reuses `raw`'s already-open FD: zero new descriptors opened, and all
                            // dirty pages are already written back fallibly so `OwnFiles` LRU
                            // eviction in phase 3 cannot lose data (review 256 #1395).
                            FinalizedInPlace::Open(Arc::new(Framed::new(
                                file,
                                parts.clone(),
                                crate::framed::unpacked_for(self.dir.host()),
                            )))
                        })
                }
                Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                    // Directory does not support hard-linking: copy into a fresh framed file,
                    // write back fallibly, and close immediately so `raw_path` remains intact on
                    // any failure and peak extra FDs stay <= 1 (review 250 #1338, review 256
                    // #1395/#1396).
                    self.write_own_framed(*extent, *end, |at, buf| {
                        raw.read_at(buf, at).map_err(Error::from)
                    })
                    .map(|size| {
                        linked_in_place.push(path.clone());
                        // In-place link unsupported: fell back to copying `*end` bytes.
                        sealed_new = sealed_new.saturating_sub(1);
                        sealed_new_bytes = sealed_new_bytes.saturating_sub(*end);
                        copies += 1;
                        copied += *end;
                        largest = largest.max(*end);
                        FinalizedInPlace::Evicted(size)
                    })
                }
                Err(err) => Err(Error::new(err).context(format!("linking {raw_path} {path}"))),
            };
            match result {
                Ok(finalized) => finalized_in_place[i] = Some(finalized),
                Err(err) => {
                    for (ext, offset, len) in tail_touched {
                        state.uncommitted.mark_tail_dirty(ext, offset, len);
                    }
                    for path in linked_in_place {
                        // Best-effort cleanup; create/link helpers handle leftovers on retry.
                        let _ = self.dir.remove(&path);
                    }
                    self.abort_staged_seal(staged);
                    return Err(err);
                }
            }
        }
        // Phase 3: infallibly apply all staged own-extent seals, abandoned raw cleanups, and
        // segment placements.
        for (item, in_place_framed) in staged.own.into_iter().zip(finalized_in_place) {
            match item {
                StagedOwn::CopyFromRaw { extent, size, old_pieces, raw_path, .. } => {
                    for piece in &old_pieces {
                        state.segments.let_go(piece);
                    }
                    state.own_files.sealed_evicted(extent, size);
                    state.unreferenced.doomed.push(raw_path);
                }
                StagedOwn::InPlaceFromRaw { extent, raw_path, .. } => {
                    match in_place_framed.expect("in-place seal finalized in phase 2") {
                        FinalizedInPlace::Open(framed) => state.own_files.sealed(extent, framed),
                        FinalizedInPlace::Evicted(size) => {
                            state.own_files.sealed_evicted(extent, size)
                        }
                    }
                    state.unreferenced.doomed.push(raw_path);
                }
                StagedOwn::FromPieces { extent, size, old_pieces, .. } => {
                    for piece in &old_pieces {
                        state.segments.let_go(piece);
                    }
                    state.extents.place(&extent, Data::Own);
                    state.own_files.sealed_evicted(extent, size);
                    state.uncommitted.push(Change::MoveOwn { extent });
                }
            }
        }
        for path in staged.abandoned_raw {
            if let Err(err) = self.dir.remove(&path) {
                log::warn!("extent store: failed to remove {path}: {err}");
            }
        }
        for extent in staged.to_place {
            if let Some(entry) = state.extents.get(&extent).and_then(Entry::own) {
                let data = entry.data.clone();
                state.segments.place(extent, &data);
            }
        }
        if let Some(host) = self.dir.host() {
            host.upload_metrics.record_commit_sealed(sealed_new, sealed_new_bytes, copies, copied);
        }
        if copied > 8 << 20 {
            log::warn!(
                "extent store: cell {}'s commit sealed {} extents, copying {copies} of them, \
                 {} KiB, the largest {} KiB",
                self.cell,
                sealing.len(),
                copied >> 10,
                largest >> 10
            );
        }
        if let Some(why) = why {
            why.log(self.cell.id, state.epoch);
        }
        span.set_count(trace::EXTENTS, sealing.len() as u64);
        span.set_count(trace::BYTES, copied);
        Ok(())
    }

    /// Removes newly created own-extent files from a partially completed `seal_open`.
    fn abort_staged_seal(&self, staged: StagedSeal<D::File>) {
        for item in staged.own {
            if let Some(path) = item.created_path() {
                // Best-effort cleanup; `create_fresh_own` / `link_fresh_own` handle leftovers.
                let _ = self.dir.remove(path);
            }
        }
    }

    /// cladefs: why sealing `extent` copies it, or not, its length and how many pieces it is in;
    /// none if sealing does nothing with it (TASK-92.41).
    fn why_sealed(
        &self,
        state: &State<D::File>,
        extent: ExtentId,
    ) -> Option<(seals::Why, u64, usize)> {
        let entry = state.extents.get(&extent)?.own()?;
        match (&entry.data, state.uncommitted.packing(extent)) {
            (Data::Own, Some(Packing::Own(_))) => Some((seals::Why::Own, entry.len, 1)),
            (Data::Pieces(pieces), _) => {
                let large = entry.len >= self.options.large_extent;
                let standing = |segment| state.segments.standing(segment);
                let why = seals::Why::of_pieces(pieces, entry.len, standing, large);
                Some((why, entry.len, pieces.len()))
            }
            _ => None,
        }
    }

    /// Closes the open segment after commit `epoch`, once no write is in progress in it, if it is
    /// due: full, old, wanted closed, or at a fork; writes go to a new one. Returns it, to be
    /// framed off the commit ([`LocalCell::frame_behind`]).
    fn close_if_due(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
    ) -> Result<Option<Unframed<D::File>>, Error> {
        if !state.segments.due(&self.options) {
            return Ok(None);
        }
        self.close_open_segment(state, epoch).map(Some)
    }

    /// Seals `extent`, which a commit seals, in one run in the open segment, or in a file of its
    /// own, framed, if it is large, copying its data there unless it is. cladefs: or where it is,
    /// if one run of a segment filled since the last commit, which the commit goes on with
    /// (`Segments::fill`, TASK-92.41); a copy past the open segment's room filling it, and going in
    /// the next. Returns the bytes it copied, if it copied them.
    fn seal(
        &self,
        state: &mut State<D::File>,
        extent: ExtentId,
        staged: &mut StagedSeal<D::File>,
    ) -> Result<u64, Error> {
        let Some(entry) = state.extents.get(&extent) else {
            // cladefs: opened by a write abandoned, none since: defer removing its raw file until
            // the whole `seal_open` batch succeeds so a partial-seal abort never leaves an
            // unlinked open inode behind (TASK-79.5, review 250 #1339).
            if let Some((Packing::Own(_), opening)) = state.uncommitted.opening_ref(extent) {
                staged.abandoned_raw.push(open_extent_path(extent, opening));
            }
            return Ok(0);
        };
        // In the bucket: encrypted there.
        let Some(entry) = entry.own().cloned() else { return Ok(0) };
        let large = entry.len >= self.options.large_extent;
        match (&entry.data, state.uncommitted.opening(extent)) {
            (Data::Bucket(_), _) => return Ok(0),
            // Written to a raw file of its own, which it is framed from, or in.
            (Data::Own, Some((Packing::Own(raw), opening))) => {
                let overlays = state.uncommitted.own_overlays(extent);
                if !overlays.is_empty() {
                    let size = self.write_own_framed(extent, entry.len, |at, buf| {
                        let mut pins = ReadPins::new(Arc::clone(&self.punch_pins));
                        let parts = self.parts_locked(
                            state,
                            extent,
                            &entry,
                            at,
                            buf.len() as u64,
                            &mut pins,
                        )?;
                        self.read_parts(&parts, buf)
                    })?;
                    staged.own.push(StagedOwn::CopyFromRaw {
                        extent,
                        size,
                        old_pieces: overlays,
                        raw_path: open_extent_path(extent, opening),
                        path: extent_path(extent),
                    });
                    return Ok(entry.len);
                }
                // Fill any remaining uninitialized sectors in `0..entry.len` (e.g. from an
                // abandoned concurrent write before commit) with encrypted zeros before framing
                // (board 15198).
                for (gap_start, gap_end) in
                    state.uncommitted.own_uninitialized_gaps(extent, entry.len, false)
                {
                    write_encrypted_zeros(&raw, gap_start, gap_end)?;
                    state.uncommitted.mark_own_initialized(extent, gap_start, gap_end);
                }
                let (copied, item) = self.seal_own(extent, opening, raw, entry.len)?;
                staged.own.push(item);
                return Ok(copied);
            }
            (Data::Pieces(pieces), _) if !large => {
                let one_run = matches!(pieces[..], [piece] if state.segments.seals_in(piece.segment)
                    && piece.extent_offset == 0
                    && piece.len == entry.len);
                if one_run {
                    staged.to_place.push(extent);
                    return Ok(0);
                }
            }
            _ => {}
        }
        let Data::Pieces(pieces) = &entry.data else {
            bail!("{extent:?}, open, is in neither segments nor a file of its own")
        };
        let mut data = Aligned::new(entry.len as usize);
        {
            let mut pins = ReadPins::new(Arc::clone(&self.punch_pins));
            let parts = self.parts_locked(state, extent, &entry, 0, entry.len, &mut pins)?;
            self.read_parts(&parts, data.as_mut_slice())?;
        }
        if large {
            let data = data.as_slice();
            let size = self.write_own_framed(extent, entry.len, |at, buf| {
                buf.copy_from_slice(&data[at as usize..at as usize + buf.len()]);
                Ok(())
            })?;
            staged.own.push(StagedOwn::FromPieces {
                extent,
                size,
                old_pieces: pieces.clone(),
                path: extent_path(extent),
            });
            return Ok(entry.len);
        }
        let new_pieces = vec![self.copy_to_segment(state, &data, written::Kind::Copied)?];
        state.uncommitted.push(Change::Move { extent, pieces: new_pieces.clone() });
        // Its old places go only once the new copy succeeded, so a transient write/create error
        // leaves the extent readable and retryable (board 15015). Reset `open.overwritten` as the
        // pieces consolidate into one run so wasted-space accounting stays exact (review 250 #1341).
        let mut old_bytes = 0u64;
        for piece in pieces {
            state.segments.let_go(piece);
            old_bytes += piece.len;
        }
        state.uncommitted.consolidated(extent, old_bytes);
        state.extents.place(&extent, Data::Pieces(new_pieces));
        staged.to_place.push(extent);
        Ok(entry.len)
    }

    /// Copies `data`, an extent's whole, into one run of the open segment, written as `kind`:
    /// cladefs: in the next, the open one full, which the commit goes on with past it
    /// (TASK-92.41). Returns the run.
    fn copy_to_segment(
        &self,
        state: &mut State<D::File>,
        data: &Aligned,
        kind: written::Kind,
    ) -> Result<Piece, Error> {
        let len = data.as_slice().len() as u64;
        if !state.segments.fits(len, self.options.segment_limit()) {
            state.segments.fill(&*self.dir, state.epoch)?;
        }
        let open = state.segments.open_segment();
        let (file, at) = state.segments.append(len)?;
        let piece = Piece { segment: open, offset: at, extent_offset: 0, len };
        if let Err(err) = file.write_at(data.as_slice(), at) {
            state.segments.let_go(&piece);
            state.uncommitted.let_go(len);
            return Err(err.into());
        }
        written::wrote(kind, data.as_slice().len());
        state.segments.appended(open, at, len);
        self.see_ahead(state);
        Ok(piece)
    }

    /// cladefs: seals `extent`, open in `raw`, a raw file of its own, of its `len` bytes, in its
    /// own file, framed: in place, if none of its parts compresses, as an object of such parts
    /// holds them as they are, where they are (`extent_frame::Packer::in_place`), its tail write
    /// and hard-link deferred until phase 2 of `seal_open` so an aborted batch never leaves a
    /// framing tail inside a writable extent (review 250 #1337/#1338); or else in a file of its
    /// own, as [`LocalCell::write_own_framed`] frames one, the parts before the first that
    /// compresses copied there. A large extent's data was written twice, in its raw file, which
    /// the host's disk wrote back as its guest wrote it, and in the framed file: as much again as
    /// its guest wrote, its framings and the disk's other writers waiting behind it (TASK-310). In
    /// place, its bytes don't change, which a read of the raw file in progress reads. Returns the
    /// bytes it copied (none in place) and the staged seal. cladefs: an encrypted cell's in place
    /// too, its raw file's XTS sectors the object's parts, each tagged as it is read, stored, then
    /// decrypted to be packed (TASK-411.23); its parts before the first that compresses are not
    /// its copy's, encrypted with AES-GCM: framed anew, whole, in a copy then.
    fn seal_own(
        &self,
        extent: ExtentId,
        opening: u64,
        raw: Arc<RawFile<D::File>>,
        len: u64,
    ) -> Result<(u64, StagedOwn<D::File>), Error> {
        let (raw_path, path) = (open_extent_path(extent, opening), extent_path(extent));
        let (dek, key) = self.keys.try_encrypting()?;
        let mut packer = extent_frame::Packer::new((&dek, key));
        let sectors = raw.sectors();
        // cladefs: in place, whole sectors of its raw file, under the raw file's key (TASK-411.23).
        // Require the raw file to have no bytes past `len` (e.g. from an aborted in-place seal
        // trailer or a dropped extending write); otherwise seal by copy so the framed trailer sits
        // at exact EOF (review 255 #1385).
        let in_place = len.is_multiple_of(SECTOR) && raw.file().size()? <= len;
        let mut raw_parts = Vec::new();
        let mut data = Aligned::new(len.min(OWN_CHUNK) as usize);
        // The framed file, once a part compresses.
        let mut framed: Option<D::File> = None;
        for at in (0..len).step_by(OWN_CHUNK as usize) {
            let buf = &mut data.as_mut_slice()[..(len - at).min(OWN_CHUNK) as usize];
            if in_place && framed.is_none() {
                raw.file().read_at(buf, at)?;
                let parts =
                    (buf.chunks(extent_frame::PART as usize).zip(at / extent_frame::PART..))
                        .map(|(part, index)| extent_frame::RawPart::of(index, part, sectors));
                raw_parts.extend(parts);
                raw.decrypt(at, buf);
            } else {
                raw.read_at(buf, at)?;
            }
            let end = packer.end();
            let concurrent = self.dir.concurrent();
            let packed = packer.push_with(buf, |first, parts, key| {
                crate::framing::pack_parts(first, parts, key, concurrent)
            });
            // As they are, where they are, as those before.
            if framed.is_none() && in_place && packer.stored_raw() {
                continue;
            }
            let file = match &mut framed {
                Some(file) => file,
                // Its raw parts before are no parts of a cell at a version's, encrypted with
                // AES-GCM: framed anew, whole.
                None if end > 0 => {
                    let size = self.write_own_framed(extent, len, |at, buf| {
                        raw.read_at(buf, at).map_err(Error::from)
                    })?;
                    return Ok((
                        len,
                        StagedOwn::CopyFromRaw {
                            extent,
                            size,
                            old_pieces: Vec::new(),
                            raw_path,
                            path,
                        },
                    ));
                }
                None => {
                    let file =
                        self.create_fresh_own(&path).with_context(|| format!("creating {path}"))?;
                    framed.insert(file)
                }
            };
            if let Err(err) = file.write_at(&packed, end) {
                // Best-effort cleanup of partial file; `create_fresh_own` handles leftovers.
                let _ = self.dir.remove(&path);
                return Err(err.into());
            }
            written::wrote(written::Kind::Own, packed.len());
        }
        match framed {
            Some(file) => {
                let end = packer.end();
                let (tail, _parts) =
                    packer.finish_parts(&own_footer(extent, self.dir.host(), self.bucket_storage));
                let size = end + tail.len() as u64;
                if let Err(err) = file.write_at(&tail, end).and_then(|()| file.write_back(0, size))
                {
                    // Best-effort cleanup of partial file; `create_fresh_own` handles leftovers.
                    let _ = self.dir.remove(&path);
                    return Err(err.into());
                }
                written::wrote(written::Kind::Own, tail.len());
                Ok((
                    len,
                    StagedOwn::CopyFromRaw { extent, size, old_pieces: Vec::new(), raw_path, path },
                ))
            }
            None => {
                let mut in_place = extent_frame::Packer::in_place(raw.sectors().clone());
                in_place.push_raw_parts(raw_parts);
                let end = in_place.end();
                let (tail, parts) = in_place.finish_parts(&own_footer(
                    extent,
                    self.dir.host(),
                    self.bucket_storage,
                ));
                Ok((0, StagedOwn::InPlaceFromRaw { extent, raw, parts, tail, end, raw_path, path }))
            }
        }
    }

    /// Creates an own-extent framed file at `path`, removing any partial leftover from an earlier
    /// transient failure so retries never fail with `EEXIST` (board 15015).
    fn create_fresh_own(&self, path: &str) -> io::Result<D::File> {
        match self.dir.create(path, true) {
            Ok(file) => Ok(file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                self.dir.remove(path)?;
                self.dir.create(path, true)
            }
            Err(err) => Err(err),
        }
    }

    /// Hard-links `raw_path` to own-extent framed `path`, removing any stale leftover at `path`
    /// on `AlreadyExists` (board 15015, review 245).
    fn link_fresh_own(&self, raw_path: &str, path: &str) -> io::Result<()> {
        match self.dir.link(raw_path, path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                self.dir.remove(path)?;
                self.dir.link(raw_path, path)
            }
            Err(err) => Err(err),
        }
    }

    /// Writes `extent`'s own file, framed, of its `len` bytes, which `read` reads, by ranges, into
    /// buffers: so many parts at a time. Fallibly writes back all dirty pages and closes the file
    /// before returning its byte size so staged sealing holds at most one extra FD at a time and
    /// `OwnFiles` LRU eviction can never lose dirty data (review 256 #1395/#1396).
    fn write_own_framed(
        &self,
        extent: ExtentId,
        len: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        let path = extent_path(extent);
        let file = self.create_fresh_own(&path).with_context(|| format!("creating {path}"))?;
        let written = (|| -> Result<u64, Error> {
            let (dek, key) = self.keys.try_encrypting()?;
            let mut packer = extent_frame::Packer::new((&dek, key));
            let mut data = Aligned::new(len.min(OWN_CHUNK) as usize);
            for at in (0..len).step_by(OWN_CHUNK as usize) {
                let buf = &mut data.as_mut_slice()[..(len - at).min(OWN_CHUNK) as usize];
                read(at, buf)?;
                let end = packer.end();
                let concurrent = self.dir.concurrent();
                let packed = packer.push_with(buf, |first, parts, key| {
                    crate::framing::pack_parts(first, parts, key, concurrent)
                });
                file.write_at(&packed, end)?;
                written::wrote(written::Kind::Own, packed.len());
            }
            let end = packer.end();
            let (tail, _parts) =
                packer.finish_parts(&own_footer(extent, self.dir.host(), self.bucket_storage));
            let size = end + tail.len() as u64;
            file.write_at(&tail, end)?;
            written::wrote(written::Kind::Own, tail.len());
            file.write_back(0, size)?;
            Ok(size)
        })();
        match written {
            Ok(size) => Ok(size),
            Err(err) => {
                // Remove partial own-extent file so retry starts cleanly (board 15015).
                let _ = self.dir.remove(&path);
                Err(err)
            }
        }
    }

    /// Closes the open segment, after commit `epoch`: its footer, of what the commits since it
    /// opened changed, stamped by the chain of the uploader's writer, if any, after its data, which
    /// is to be framed in a file of its own, as object storage keeps segments; and opens another.
    fn close_open_segment(
        &self,
        state: &mut State<D::File>,
        epoch: u64,
    ) -> Result<Unframed<D::File>, Error> {
        let unframed = state.segments.close(&*self.dir, epoch, state.next_sequence)?;
        self.enqueue(state, &unframed);
        Ok(unframed)
    }

    /// cladefs: `unframed`, a segment just closed, is a segment of the write-ahead log from now on,
    /// until acknowledged (TASK-165.9), holding the bytes of its data framed, and of the extents
    /// stored on their own its footer names.
    fn enqueue(&self, state: &mut State<D::File>, unframed: &Unframed<D::File>) {
        #[cfg(any(test, feature = "audit"))]
        state.closed(&unframed.footer, self.paths);
        let own: u64 = unframed.footer.contents.own.iter().map(|(_, len)| len).sum();
        let bytes = unframed.len() + own;
        state.wal.push(unframed.number().number, unframed.footer.clone(), bytes);
        if self.ephemeral.is_none() {
            let cell_id = self.cell.id;
            let segments = &state.segments;
            state.wal.evict_excess_footers(|number| {
                segments.is_framed_durable(SegmentId { cell: cell_id, number })
            });
        }
        self.update_ephemeral_checkpoint_reserve(state);
    }

    /// Has the next commit close the open segment, whatever it holds: for its data to be uploaded
    /// with its footer.
    pub fn close_segment(&self) -> Result<(), Error> {
        self.writable()?.segments.want_close();
        Ok(())
    }

    /// cladefs: closes the open segment now, between commits, once no write is in progress in it,
    /// if commits made since it opened, or forks: for its uploader to upload what the commits made
    /// so far without waiting for the next. Writes wait for the closing alone: it is framed, and
    /// made durable, by a framing that ends itself, as a commit's closing is
    /// ([`LocalCell::frame_behind`]), waited for holding no lock, so that the cell serves its
    /// writes, reads and commits meanwhile, which read the segment from its raw file (TASK-41.1).
    /// Its framed file is durable when this returns; its raw file goes once the commits its footer
    /// names are durable, as a commit's closing's does: so that opening the cell reads no segment
    /// whose raw file is gone (TASK-92.16). Returns whether it closed.
    pub async fn close_now(&self) -> Result<bool, Error> {
        self.close_now_unless(false).await
    }

    /// cladefs: closes as [`LocalCell::close_now`] does, unless the guest is filling the segment it
    /// would close (`Segments::filling`): its next commit seals in place what is one run in it,
    /// where closed now that commit copies all it wrote since out of it (TASK-92.41). What an
    /// uploader's interval does; a commit waiting for its upload closes it whatever it holds.
    /// Returns whether it closed.
    pub async fn close_now_unless_filling(&self) -> Result<bool, Error> {
        self.close_now_unless(true).await
    }

    /// cladefs: closes as [`LocalCell::close_now`] does, `unless_filling` as
    /// [`LocalCell::close_now_unless_filling`] does, for the uploader: until its framing wrote its
    /// framed file, which it uploads, not until the framing made it durable, which its raw file
    /// and log stand for meanwhile, until the commits its footer names are (TASK-384). A durable
    /// commit waited, one after another, for the segment's framed file synced, the directory of
    /// framed files after it, each a commit of the host's journal, before its upload began.
    /// Returns whether it closed.
    pub async fn close_for_upload(&self, unless_filling: bool) -> Result<bool, Error> {
        let closed = self.close_between_commits(unless_filling).await?;
        let Some(number) = closed else { return Ok(false) };
        self.wait_for_writings([number]).await.context("closing the open segment")?;
        Ok(true)
    }

    /// Starts closing the open segment between commits for the uploader without waiting for
    /// background framing to finish, so the uploader can keep polling in-flight uploads and
    /// acknowledgements while framing retries transient disk errors (review 250 #1343).
    pub(crate) async fn start_close_for_upload(&self, unless_filling: bool) -> Result<bool, Error> {
        Ok(self.close_between_commits(unless_filling).await?.is_some())
    }

    /// cladefs: [`LocalCell::close_now`], unless `filling` and the guest is filling the segment.
    async fn close_now_unless(&self, filling: bool) -> Result<bool, Error> {
        let Some(number) = self.close_between_commits(filling).await? else { return Ok(false) };
        loop {
            enum Step<W> {
                Done(Option<String>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                if !state.segments.is_framing(number) {
                    return Step::Done(state.segments.framing_failure(number).map(str::to_owned));
                }
                if !state.framing.running && !state.framing.syncing {
                    let err = deferred_err
                        .unwrap_or_else(|| anyhow!("deferred framing for segment {number:?}"));
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(Some(error)) => bail!("closing the open segment: framing it: {error}"),
                Step::Done(None) => return Ok(true),
                Step::Err(err) => return Err(err.context("closing the open segment: framing it")),
                Step::Wait(ready) => ready.await,
            }
        }
    }

    /// cladefs: closes the open segment, between commits, as [`LocalCell::close_now`] does, framing
    /// it behind, and returns it: none if no commit came since it opened, nor fork, or the cell is
    /// closed. cladefs: or the first segment filled since the last commit, holding commits, which
    /// would wait for the next otherwise (`Segments::fill`, TASK-92.41).
    async fn close_between_commits(
        &self,
        unless_filling: bool,
    ) -> Result<Option<SegmentId>, Error> {
        let _committing = self.committing.lock().await;
        let busy = |state: &State<D::File>| {
            rules().close_waits_for_writers && state.segments.closing_writers() > 0
        };
        // The state looked at, and new writes held back, as a commit holds them
        // (`LocalCell::commit_locked`), then let go of before any await.
        let waiting = {
            let state = self.state()?;
            // Closing/closed, it changes nothing: its last segment closes when it is next opened
            // (review 255 #1384).
            if state.standing.is_closing() || !state.segments.has_commits(state.epoch) {
                return Ok(None);
            }
            if unless_filling && state.segments.filling() {
                return Ok(None);
            }
            let mut locked = state.into_locked();
            locked.gate.hold();
            busy(&locked)
        };
        let mut locked = match waiting {
            true => self.lock_holding_writes(busy).await,
            false => self.lock(),
        };
        locked.gate.release();
        self.idle.notify(usize::MAX);
        let mut state = Readable::rechecked(locked, self.cell)?;
        // cladefs: and closed while it waited, as before (TASK-83, review 255 #1384).
        if state.standing.is_closing() {
            return Ok(None);
        }
        let epoch = state.epoch;
        let unframed = crate::upload::blocking(|| {
            let state: &mut State<D::File> = &mut state;
            let closed = match state.segments.has_full() {
                true => {
                    let unframed = state.segments.close_first_full(epoch, state.next_sequence);
                    self.enqueue(state, &unframed);
                    Ok(unframed)
                }
                false => self.close_open_segment(state, epoch),
            };
            // `Segments::close` changes nothing on failure; transient OS errors stay retryable
            // without poisoning the cell (board 15015).
            if let Err(error) = &closed
                && !is_transient_io(error)
            {
                state.fail(error);
            }
            closed
        });
        let unframed = unframed.context("closing the open segment")?;
        let number = unframed.number();
        crate::upload::blocking(|| self.frame_behind(&mut state, [unframed]));
        Ok(Some(number))
    }
}
