// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Write admission, placement and completion.

use super::*;

impl<D: Dir> LocalCell<D> {
    /// Fails unless I/O of `len` bytes at `offset` in an extent is aligned to blocks, and ends
    /// within the most an extent holds.
    pub fn check_io(&self, offset: u64, len: u64) -> Result<(), Error> {
        let block_size = self.block_size as u64;
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) || len == 0 {
            bail!(Unaligned { offset, len });
        }
        if offset.checked_add(len).is_none_or(|end| end > self.options.max_extent) {
            bail!(TooLong { offset, len });
        }
        Ok(())
    }

    /// A segment's file, opened if it isn't: the open segment's raw, a closed one's framed.
    pub(super) fn segment_file(
        &self,
        state: &mut State<D::File>,
        number: SegmentId,
    ) -> Result<Source<D::File>, Error> {
        state.segments.source(&*self.dir, number)
    }

    /// The file `extent`'s data is in, stored on its own: raw while it is open, framed once sealed.
    pub(super) fn own_source(
        &self,
        state: &mut State<D::File>,
        extent: ExtentId,
    ) -> Result<Source<D::File>, Error> {
        match state.uncommitted.packing(extent) {
            Some(Packing::Own(file)) => Ok(Source::Raw(file.clone())),
            _ => Ok(Source::Framed(state.own_files.file(&*self.dir, extent)?)),
        }
    }

    /// Whether a commit, or a closing between commits, waits for the writes in progress, holding
    /// new ones back ([`LocalCell::begin_write`]).
    pub fn holding_writes(&self) -> bool {
        self.lock().gate.is_held()
    }

    /// Begins writing `len` bytes at `offset` in `extent`, which must be the cell's and
    /// open: not yet written, or written since the last commit. The caller writes the data to the
    /// returned write's file, and finishes it.
    pub async fn begin_write(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Write<'_, D>, Error> {
        // Not while a commit, or a closing between commits, waits for the writes in progress.
        loop {
            if let Some(write) =
                host_fs::blocking_async(|| self.try_begin_write(extent, offset, len)).await?
            {
                return Ok(write);
            }
            self.wait_until_write_ready(extent, offset, offset + len).await;
        }
    }

    /// cladefs: begins a write as [`LocalCell::begin_write`] does, or, while a commit, a closing
    /// between commits, or an overlapping in-flight `Packing::Own` write holds writes back,
    /// returns `None` at once: what `begin_write` awaits the end of
    /// ([`LocalCell::wait_until_writes_resume`]), holding no thread, as the writes in progress
    /// that the commit waits for may need the thread to end (board 820, 2944; review 353 #2076).
    pub fn try_begin_write(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Option<Write<'_, D>>, Error> {
        self.check_io(offset, len)?;
        if extent.cell != self.cell.id {
            bail!(OtherCell(extent));
        }
        if extent.sequence == u64::MAX {
            bail!(LastSequence(extent));
        }
        let state = self.writable()?;
        if state.gate.is_held()
            || state.uncommitted.has_overlapping_own_in_flight(extent, offset, offset + len)
        {
            return Ok(None);
        }
        self.begin_write_locked(state, extent, offset, len).map(Some)
    }

    /// cladefs: awaits, holding no thread, the time no commit, nor closing between commits, holds
    /// writes back ([`LocalCell::try_begin_write`]).
    pub async fn wait_until_writes_resume(&self) {
        drop(self.lock_when(|state| !(state.gate.is_held())).await);
    }

    /// Awaits until neither the write gate nor an overlapping in-flight `Packing::Own` write on
    /// `extent` blocks `offset..end` (review 353 #2076).
    async fn wait_until_write_ready(&self, extent: ExtentId, offset: u64, end: u64) {
        drop(
            self.lock_when(|state| {
                !state.gate.is_held()
                    && !state.uncommitted.has_overlapping_own_in_flight(extent, offset, end)
            })
            .await,
        );
    }

    /// cladefs: fails unless `extent`, the cell's, whose life in `state` is `life`, may be opened,
    /// as a write opens it: unless it is open, or never sealed by the cell, held or freed
    /// ([`SpentExtent`], TASK-79.6). One kept, freed, is spent if it was the cell's own.
    fn check_opens(state: &State<D::File>, life: &Life<'_>, extent: ExtentId) -> Result<(), Error> {
        match life {
            Life::Open(_) | Life::Unknown => Ok(()),
            Life::Held(_) => bail!(SealedExtent(extent)),
            Life::Spent => bail!(SpentExtent(extent)),
            Life::Kept(_) if state.spent.contains(extent.sequence) => bail!(SpentExtent(extent)),
            Life::Kept(_) => Ok(()),
        }
    }

    /// Begins a write, as [`LocalCell::begin_write`] says, with `state`, writable, held, and no
    /// commit holding writes back.
    pub(super) fn begin_write_locked(
        &self,
        mut state: Writable<'_, D::File>,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Write<'_, D>, Error> {
        let end = offset + len;
        let (grows, to_segment, own_overlay, overwrites) = {
            let life = state.life(extent);
            Self::check_opens(&state, &life, extent)?;
            let current = life.held();
            let grows = end.saturating_sub(current.map_or(0, Entry::len));
            let own_overlay = matches!(state.uncommitted.packing(extent), Some(Packing::Own(_)))
                && state.uncommitted.needs_own_overlay(extent, offset, end);
            let to_segment = match state.uncommitted.packing(extent) {
                Some(Packing::Segment) => true,
                Some(Packing::Own(_)) => own_overlay,
                None => !self.opens_own(&state.uncommitted, end),
            };
            // cladefs: what it writes over, in a segment, takes room too (TASK-79.2), as the writes
            // that finished left the extent: not its holes (TASK-160.16). For `Packing::Own`
            // overwrite overlays (board 15552), all `len` bytes are staged in a segment on top of
            // the raw file until sealing.
            let overwrites = match current.and_then(Entry::own).map(|entry| &entry.data) {
                Some(Data::Pieces(pieces)) if to_segment => covered(pieces, offset, end),
                Some(Data::Own) if own_overlay => len,
                _ => 0,
            };
            (grows, to_segment, own_overlay, overwrites)
        };
        // cladefs: whole sectors, which the open segment takes, and its seal, copying it whole from
        // its start, appends there (TASK-411.8): refused before the extent opens. cladefs: and
        // which large extents' raw files take, encrypted a sector at a time (TASK-411.5).
        Unsectored::check(offset, len)?;
        state.check_room(grows, overwrites)?;
        // cladefs: within its disk's allowance and its tenant's limits, with room left for what the
        // cell's own work adds for it, which nothing refuses (doc-22, TASK-539.8); or within what
        // its guest was granted, transferring from its grant's already-admitted pledge so total
        // pledged bytes never exceed admission limits (board 14982, hotbed review 253).
        let wasted = state.uncommitted.wasted() + overwrites;
        let mut from_grant = false;
        let pledge = match self.dir.footprint() {
            Some(footprint) => {
                let write_cost = footprint.admitted(len, grows);
                let unavailable = state.space.unavailable(wasted);
                let split = (overwrites == 0 && len <= grows)
                    .then(|| {
                        let granted = state.granted.as_mut()?;
                        if unavailable + grows > granted.ceiling {
                            return None;
                        }
                        granted.pledge.as_mut()?.split(write_cost)
                    })
                    .flatten();
                match split {
                    Some(pledge) => {
                        from_grant = true;
                        Some(pledge)
                    }
                    None => Some(footprint.admit(len, grows)?),
                }
            }
            None => None,
        };
        let reserved = (|| -> Result<_, Error> {
            if to_segment {
                self.make_room(&mut state, len)?;
            }
            let (packing, opening) = match state.uncommitted.opening(extent) {
                Some(opened) => opened,
                None => {
                    let next_opening = state.uncommitted.next_opening();
                    let packing = if to_segment {
                        Packing::Segment
                    } else {
                        // Raw until it is sealed, when it is framed in its own file.
                        Packing::Own(Arc::new(self.create_raw(extent, next_opening)?))
                    };
                    let opening = state.uncommitted.open(extent, packing.clone());
                    debug_assert_eq!(opening, next_opening);
                    (packing, opening)
                }
            };
            let (file, file_offset, segment) = match packing {
                Packing::Own(_) if own_overlay => {
                    let (number, file, at) = state.segments.reserve(len)?;
                    state.uncommitted.begin_own_write(extent, offset, end, false);
                    (file, at, Some(number))
                }
                Packing::Own(file) => {
                    // If an aborted in-place seal wrote a framing tail past the extent's former
                    // end, overwrite it with encrypted zeros before any sparse extension can
                    // expose those bytes as guest data (board 15015, review 250 #1337).
                    if let Some((dirty_start, dirty_len)) = state.uncommitted.dirty_tail(extent)
                        && end > dirty_start
                    {
                        let dirty_end = dirty_start + dirty_len.next_multiple_of(SECTOR);
                        write_encrypted_zeros(&file, dirty_start, dirty_end)?;
                        state.uncommitted.clear_dirty_tail(extent);
                        state.uncommitted.mark_own_initialized(extent, dirty_start, dirty_end);
                    }
                    // Initialize any unwritten sparse gap sectors in `0..offset` (excluding
                    // concurrent in-flight writes) with encrypted zeros so XTS decryption reads
                    // back exact zeros instead of garbage from filesystem zero holes (board 15198).
                    for (gap_start, gap_end) in
                        state.uncommitted.own_uninitialized_gaps(extent, offset, true)
                    {
                        write_encrypted_zeros(&file, gap_start, gap_end)?;
                        state.uncommitted.mark_own_initialized(extent, gap_start, gap_end);
                    }
                    state.uncommitted.begin_own_write(extent, offset, end, true);
                    (file, offset, None)
                }
                Packing::Segment => {
                    let (number, file, at) = state.segments.reserve(len)?;
                    (file, at, Some(number))
                }
            };
            Ok((opening, file, file_offset, segment))
        })();
        let (opening, file, file_offset, segment) = match reserved {
            Ok(parts) => parts,
            Err(err) => {
                if from_grant
                    && let Some(pledge) = pledge
                    && let Some(Granted { pledge: Some(grant_pledge), .. }) = state.granted.as_mut()
                {
                    grant_pledge.join(pledge);
                }
                return Err(err);
            }
        };
        let reserved_wasted = if own_overlay { len } else { 0 };
        state.space.reserve(grows);
        if reserved_wasted > 0 {
            state.uncommitted.reserve_wasted(reserved_wasted);
        }
        Self::regrant(&mut state);
        state.gate.pass();
        Ok(Write {
            cell: self,
            extent,
            opening,
            extent_offset: offset,
            len,
            file,
            offset: file_offset,
            segment,
            own_overlay,
            reserved_wasted,
            grows,
            finished: false,
            pledge,
        })
    }

    /// Whether an extent opening, by a write ending at `end`, goes to a raw file of its own: if it
    /// reaches `large_extent`. cladefs: and fewer than `open_files` of those open, `uncommitted`'s,
    /// are, each holding a file open until its commit (board 12555, hotbed question 559): past
    /// them, it goes to segments, as one written there and grown large does, which its commit
    /// copies into its own file. Before, a VM process writing a block at the end of as many extents
    /// as it liked, never committing, held a file open for each, unbounded by the cell's options,
    /// and its daemon's limit of open files ran out under every other cell (`EMFILE`).
    fn opens_own(&self, uncommitted: &Uncommitted<D::File>, end: u64) -> bool {
        end >= self.options.large_extent && uncommitted.own() < self.options.open_files
    }

    /// The raw file of `extent`, not open, made for its writes until it is sealed. cladefs: one
    /// left at its path holds nothing the extent does, as no open extent's writes go to it: a
    /// free's, of the extent while it was open, which the next commit's flush removes. It makes
    /// way, so that the extent may be written anew before that flush (TASK-79.5). cladefs:
    /// encrypted under its cell's newest DEK, from a salt of its own kept in memory alone, as the
    /// file never outlives the process: an opening removes those left (TASK-411.5).
    fn create_raw(&self, extent: ExtentId, opening: u64) -> Result<RawFile<D::File>, Error> {
        let (dir, path) = (&*self.dir, open_extent_path(extent, opening));
        let created = match dir.create(&path, true) {
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                dir.remove(&path).and_then(|()| dir.create(&path, true))
            }
            created => created,
        };
        let (dek, key) = self.keys.try_encrypting()?;
        let encryption = Arc::new(RawEncryption::new(&dek, key));
        Ok(RawFile::new(created.with_context(|| format!("creating {path}"))?, encryption))
    }

    /// cladefs: makes room in the open segment for a write of `len` bytes, if it has none: writes
    /// go to the next (TASK-79.2). The open segment, full, takes no more, and waits for the next
    /// commit, which seals in place what is one run in it and closes it (`Segments::fill`,
    /// TASK-92.41): holding the state alone, so that the write waits neither for a commit in
    /// progress, nor for the writes in the segment, which go on, nor for a framing. Before, it was
    /// closed then, holding commits, or set aside, and the next commit copied out of it every
    /// extent written since.
    fn make_room(&self, state: &mut State<D::File>, len: u64) -> Result<(), Error> {
        if state.segments.fits(len, self.options.segment_limit()) {
            return Ok(());
        }
        state.segments.fill(&*self.dir, state.epoch)?;
        Ok(())
    }

    /// Records `write`, done; returns what of the open segment's raw file to write back, if
    /// anything ([`Segments::write_behind`]).
    pub(super) fn finish_write(&self, write: &mut Write<'_, D>) -> Option<Behind<D::File>> {
        let mut state = self.lock();
        self.finish_write_in(&mut state, write)
    }

    /// Records `write` while already holding `state` lock (review 1036 #5668).
    pub(super) fn finish_write_in(
        &self,
        state: &mut State<D::File>,
        write: &mut Write<'_, D>,
    ) -> Option<Behind<D::File>> {
        // A write to an extent freed since it began is dropped, as though it finished before the
        // free: the extent, if written again since, is another opening's, whose data may go
        // elsewhere, and which its bytes are no part of (TASK-79.1). A commit waits for the writes
        // in progress before it seals what they write to: a free, not a seal, ended the opening.
        if rules().drop_writes_to_freed_extents
            && !state.uncommitted.is_open_in(write.extent, write.opening)
        {
            drop(write.pledge.take());
            self.drop_write(state, write);
            return None;
        }
        state.space.unreserve(write.grows);
        if write.reserved_wasted > 0 {
            state.uncommitted.unreserve_wasted(write.reserved_wasted);
        }
        let extent = write.extent;
        let end = write.extent_offset + write.len;
        // A write's extent is its cell's.
        let entry = state.extents.written(extent, || {
            state.space.entered(true);
            Extent {
                len: 0,
                data: if write.segment.is_some() { Data::Pieces(Vec::new()) } else { Data::Own },
            }
        });
        let grew = end.saturating_sub(entry.len);
        if grew > 0 {
            state.space.grew(grew, true);
            entry.len = end;
            state.uncommitted.grew(grew);
        }
        match (write.segment, &mut entry.data) {
            (Some(number), Data::Pieces(pieces)) => {
                let piece = Piece {
                    segment: number,
                    offset: write.offset,
                    extent_offset: write.extent_offset,
                    len: write.len,
                };
                // cladefs: what the extent held of where it wrote: not its holes, which writes past
                // its end grew it by, and which it writes over nothing in (TASK-160.16).
                let over = covered(pieces, write.extent_offset, end);
                add_piece(pieces, piece);
                if state.segments.held(number, (write.offset, write.len)) {
                    self.idle.notify(usize::MAX);
                }
                state.uncommitted.wrote_over(extent, over);
                state.uncommitted.push(Change::Write { extent, piece });
            }
            // Overwrite of already-written `Packing::Own` sectors staged in a segment overlay
            // (board 15552): record the overlay piece infallibly and account its bytes as
            // overwritten until the commit frames the merged own-extent file.
            (Some(number), Data::Own) if write.own_overlay => {
                let piece = Piece {
                    segment: number,
                    offset: write.offset,
                    extent_offset: write.extent_offset,
                    len: write.len,
                };
                state.uncommitted.add_own_overlay(extent, piece);
                if state.segments.held(number, (write.offset, write.len)) {
                    self.idle.notify(usize::MAX);
                }
                state.uncommitted.wrote_over(extent, write.len);
                state.uncommitted.end_own_write(extent, write.extent_offset, end, true, false);
                state.uncommitted.push(Change::WriteOwn { extent, len: entry.len });
                self.idle.notify(usize::MAX);
            }
            // Its file is the cell's to claim once it is sealed, and framed.
            (None, Data::Own) => {
                state.uncommitted.end_own_write(extent, write.extent_offset, end, true, true);
                state.uncommitted.push(Change::WriteOwn { extent, len: entry.len });
                self.idle.notify(usize::MAX);
            }
            _ => unreachable!("an extent's data is in segments or its own file"),
        }
        // Not the last sequence, which writes refuse ([`LastSequence`]).
        state.next_sequence = state.next_sequence.max(extent.sequence.saturating_add(1));
        // Update open bytes first so `tally.reserve` already accounts for this write before its
        // pledge is released, then replenish the grant pledge without double-counting it.
        if let Some(footprint) = self.dir.footprint() {
            footprint.set_open(state.uncommitted.open_bytes());
        }
        drop(write.pledge.take());
        Self::regrant(state);
        self.written(state);
        self.see_ahead(state);
        let number = write.segment?;
        state.segments.write_behind(number, write.offset + write.len)
    }

    /// cladefs: has its footprint count its extents open as `state` holds them, which its reserve
    /// covers the sealing of (doc-22, TASK-539.8); and its grant's pledge the rest of its grant on
    /// those counts (board 14982).
    pub(super) fn count_open(&self, state: &mut State<D::File>) {
        if let Some(footprint) = self.dir.footprint() {
            footprint.set_open(state.uncommitted.open_bytes());
        }
        Self::regrant(state);
    }

    pub(super) fn abandon_write(&self, write: &Write<'_, D>) {
        self.drop_write(&mut self.lock(), write);
    }

    /// `write` is done, and holds nothing: abandoned, or to an extent freed since it began. What it
    /// wrote to a segment, if anything, is dead space; cladefs: which its writer wasted, until the
    /// next commit (TASK-79.2).
    fn drop_write(&self, state: &mut State<D::File>, write: &Write<'_, D>) {
        state.space.unreserve(write.grows);
        if write.reserved_wasted > 0 {
            state.uncommitted.unreserve_wasted(write.reserved_wasted);
        }
        if (write.segment.is_none() || write.own_overlay)
            && state.uncommitted.is_open_in(write.extent, write.opening)
        {
            state.uncommitted.end_own_write(
                write.extent,
                write.extent_offset,
                write.extent_offset + write.len,
                false,
                !write.own_overlay,
            );
            self.idle.notify(usize::MAX);
        }
        if let Some(number) = write.segment {
            state.uncommitted.let_go(write.len);
            if state.segments.dropped(number, (write.offset, write.len)) {
                self.idle.notify(usize::MAX);
            }
        }
        Self::regrant(state);
        self.written(state);
        self.see_ahead(state);
    }

    /// A write in progress is done, finished or abandoned: a commit waiting for the last goes on.
    fn written(&self, state: &mut State<D::File>) {
        if state.gate.done() {
            self.idle.notify(usize::MAX);
        }
    }

    /// Writes `data` at `offset` in `extent` (see `begin_write`).
    pub async fn write(&self, extent: ExtentId, offset: u64, data: &[u8]) -> Result<(), Error> {
        let fill = |at: u64, buf: &mut [u8]| buf.copy_from_slice(&data[at as usize..][..buf.len()]);
        self.write_with(extent, offset, data.len() as u64, data.len(), fill).await
    }

    /// cladefs: writes `len` bytes at `offset` in `extent`, as [`LocalCell::write`] does, one
    /// write, but `piece` bytes at a time at most, each of which `fill(at, buf)` fills with the
    /// bytes at `at` of them: so that what a write holds of memory is a piece, whatever its length,
    /// which a VM process names (TASK-149.17). Its pieces are whole sectors, one at least, as what
    /// reaches the open segment is ([`SECTOR`], TASK-411.8).
    pub(super) fn with_write_scratch(
        &self,
        need: usize,
        run: &mut dyn FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        thread_local! {
            // Per thread: a spare buffer, zeroed whenever its cell changes; no host's state.
            static WRITE_SCRATCH: std::cell::RefCell<(Option<u64>, Aligned)> =
                const { std::cell::RefCell::new((None, Aligned::empty())) };
        }
        const MAX_SCRATCH_CAP: usize = (2 << 20) + crate::framed::ALIGNMENT;
        let cell_id = self.cell.id;
        WRITE_SCRATCH.with(|cell| match cell.try_borrow_mut() {
            Ok(mut entry) => {
                let (last_cell, aligned) = &mut *entry;
                // Zero the entire backing buffer whenever switching cells (before any resize
                // that might shift `align_offset`) so no `fill` callback can ever inspect
                // bytes left behind by a different cell on the same thread (reviews 299, 302).
                if *last_cell != Some(cell_id) {
                    aligned.clear();
                    *last_cell = Some(cell_id);
                }
                aligned.ensure_capacity(need);
                let res = run(&mut aligned.as_mut_slice()[..need]);
                aligned.shrink_if_over(MAX_SCRATCH_CAP);
                res
            }
            // Borrowed already, by a write within this one's: a buffer of its own.
            Err(_) => {
                let mut aligned = Aligned::new(need);
                run(aligned.as_mut_slice())
            }
        })
    }

    pub async fn write_with(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        piece: usize,
        mut fill: impl FnMut(u64, &mut [u8]),
    ) -> Result<(), Error> {
        let write = self.begin_write(extent, offset, len).await?;
        let piece = (piece as u64 / SECTOR).max(1) * SECTOR;
        host_fs::blocking_async(|| -> Result<(), Error> {
            let need = len.min(piece) as usize;
            let mut run = |scratch: &mut [u8]| -> Result<(), Error> {
                let mut at = 0;
                while at < len {
                    let buf = &mut scratch[..(len - at).min(piece) as usize];
                    fill(at, buf);
                    write.write_in_place(buf, at)?;
                    at += buf.len() as u64;
                }
                Ok(())
            };
            self.with_write_scratch(need, &mut run)?;
            write.finish();
            Ok(())
        })
        .await
    }
}
