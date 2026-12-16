// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Background framing and waits for closed segments.

use super::*;

/// cladefs: what a cell's segments are framed with, behind what closed them
/// ([`LocalCell::frame_behind`]): its directory, its state, which each framing ends itself in, and
/// what is notified as one does. A framer frames the segments closed, one after another, in the
/// order they closed, each written as it goes (`Unframed::frame`), and hands it to be made durable;
/// another thread makes those framed meanwhile durable together (`segments::make_durable`), and
/// ends their framings: so that no framing waits for another's syncs, which on a disk VMs share
/// took seconds each (TASK-310). Each on a thread of its own, started as there is work for it, and
/// gone once there is none.
struct Framer<D: Dir> {
    dir: Arc<D>,
    cell: u64,
    state: Arc<SharedLock<Mutex<State<D::File>>>>,
    idle: Arc<Event>,
    segment_written: Arc<std::sync::OnceLock<Arc<tokio::sync::Notify>>>,
    held: Arc<HeldParts>,
    stop_retries: Arc<std::sync::atomic::AtomicBool>,
    bucket_storage: Option<u32>,
}

impl<D: Dir> Clone for Framer<D> {
    fn clone(&self) -> Self {
        let (dir, state, idle) = (self.dir.clone(), self.state.clone(), self.idle.clone());
        Self {
            dir,
            cell: self.cell,
            state,
            idle,
            segment_written: self.segment_written.clone(),
            held: self.held.clone(),
            stop_retries: self.stop_retries.clone(),
            bucket_storage: self.bucket_storage,
        }
    }
}

impl<D: Dir> Framer<D> {
    fn lock(&self) -> Locked<'_, D::File> {
        Locked::new(self.state.with(Mutex::lock))
    }

    fn retries_stopped(&self) -> bool {
        self.stop_retries.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The framer's thread: frames the segments queued, one after another, and looks ahead at the
    /// parts queued between, until none is.
    fn frame_queued(&self) {
        let mut state = self.lock();
        let mut eio_attempts: u32 = 0;
        loop {
            // Always bound queued + in-flight unsynced framed segments (even on the first sync
            // before any retry) so open `Framed` FDs cannot exhaust descriptors needed by
            // `sync_dir` (review 255 #1392, review 256 #1397, review 257 #1407).
            if matches!(state.framing.queue.front(), Some(Job::Frame(_)))
                && state.framing.pending_sync_len() >= MAX_PENDING_DURABLE_SEGMENTS
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
            {
                drop(state);
                framing_retry_backoff();
                state = self.lock();
                continue;
            }
            let Some(job) = state.framing.queue.pop_front() else {
                break;
            };
            let unframed = match job {
                Job::See(number, part) => {
                    state = self.see(state, number, part);
                    continue;
                }
                Job::Frame(unframed) => unframed,
            };
            // cladefs: none once the cell failed, a segment before it among what failed, saying so
            // (TASK-165.9).
            let whole = state.standing.whole();
            let number = unframed.number();
            let ahead = state.segments.take_seen(number);
            drop(state);
            let bucket_format = bucket_layout_format(self.dir.host(), self.bucket_storage);
            let framed = whole.and_then(|()| unframed.frame_as(&*self.dir, ahead, bucket_format));
            state = self.lock();
            if framed.is_ok() {
                eio_attempts = 0;
                state.framing.clear_frame_requeued();
            } else if let Err(ref error) = framed
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
                && is_transient_io(error)
                && (!is_eio_io(error) || eio_attempts < MAX_FRAMING_EIO_RETRIES)
            {
                if is_eio_io(error) {
                    eio_attempts += 1;
                }
                log::warn!("extent store: framing segment {number:?}: {error:#}: trying again");
                state.framing.mark_frame_requeued(error);
                state.framing.queue.push_front(Job::Frame(unframed));
                drop(state);
                framing_retry_backoff();
                state = self.lock();
                continue;
            } else {
                state.framing.clear_frame_requeued();
            }
            if self.wrote(&mut state, number, framed) {
                // The host refused a thread to make it durable: on this one, as it would.
                drop(state);
                self.make_written_durable();
                state = self.lock();
            }
        }
        state.framing.running = false;
        self.idle.notify(usize::MAX);
    }

    /// cladefs: looks ahead at part `part` of segment `number`, written whole, holding no lock, as
    /// its segment fills, as [`Framer::see_here`] does (TASK-400).
    fn see<'a>(
        &'a self,
        mut state: Locked<'a, D::File>,
        number: SegmentId,
        part: u64,
    ) -> Locked<'a, D::File> {
        let Some((raw, look, raw_only)) = Self::to_see(&state, number) else { return state };
        state.framing.looking = true;
        drop(state);
        fail::fail_point!("cell::looking_ahead");
        let seen = self.look(&*raw, part, look, raw_only);
        let mut state = self.lock();
        Self::saw(&mut state, (number, part), seen);
        state.framing.looking = false;
        self.idle.notify(usize::MAX);
        state
    }

    /// cladefs: looks ahead at part `part` of segment `number`, written whole, holding `state`: for
    /// its framing, which reads it no more if it frames the segment in place, nor if it holds it
    /// packed, which this has it do if the segment looks as if it will be framed in a copy; unless
    /// its framing took its parts' looks already, or the cell failed, or closed (TASK-400).
    fn see_here(&self, state: &mut State<D::File>, number: SegmentId, part: u64) {
        if let Some((raw, look, raw_only)) = Self::to_see(state, number) {
            let seen = self.look(&*raw, part, look, raw_only);
            Self::saw(state, (number, part), seen);
        }
    }

    /// cladefs: segment `number`'s raw file, if a look ahead at a part of it is for anything
    /// ([`Framer::see_here`]), the look at its parts seen so far, and whether the cell is
    /// ephemeral (raw-only look-ahead, board 11365).
    fn to_see(
        state: &State<D::File>,
        number: SegmentId,
    ) -> Option<(Arc<RawFile<D::File>>, Look, bool)> {
        let open = state.standing.whole().is_ok() && !state.standing.is_closing();
        open.then(|| state.segments.see(number)).flatten()
    }

    /// cladefs: a look ahead at part `part` of a segment, in its raw file `raw`, whose parts seen
    /// before it look as `look` says ([`framing::look_ahead`]): what it saw, and the part held, if
    /// it is to be packed: by the threads packing ahead, at the host's lowest priority, held
    /// pending until then ([`framing::pack_ahead`]); here and now, on a directory whose I/O is its
    /// callers' alone, as the cell's tests' are, and in the Shuttle tests, whose schedule no thread
    /// of the cell's runs outside of. cladefs: of an encrypted raw file too, its part seen as
    /// stored and packed, and held, in the clear, in memory, until its framing encrypts it
    /// (TASK-411.23, TASK-421). Ephemeral segments (`raw_only`) skip decryption and compression
    /// sampling (board 11365).
    fn look(
        &self,
        raw: &RawFile<D::File>,
        part: u64,
        look: Look,
        raw_only: bool,
    ) -> io::Result<(Seen, Option<Hold>)> {
        if raw_only {
            return Ok((framing::see_raw(raw, part)?, None));
        }
        if !self.dir.concurrent() || cfg!(feature = "shuttle") {
            let (seen, packed) = framing::see(raw, part, look)?;
            return Ok((seen, packed.map(|packed| self.held.hold(packed))));
        }
        let (seen, data) = framing::look_ahead(raw, part, look)?;
        let held = data.map(|data| {
            let (held, pending) = self.held.pend();
            framing::pack_ahead(part, data, pending);
            held
        });
        Ok((seen, held))
    }

    /// cladefs: a look ahead at part `part` of segment `number` saw `seen`, holding the part, or
    /// to, if it is to be packed, or failed: its framing reads the part itself then, which fails as
    /// it may.
    fn saw(
        state: &mut State<D::File>,
        (number, part): (SegmentId, u64),
        seen: io::Result<(Seen, Option<Hold>)>,
    ) {
        match seen {
            Ok((seen, held)) => state.segments.saw(number, part, seen, held),
            Err(err) => log::warn!("extent store: looking at part {part} of {number:?}: {err}"),
        }
    }

    /// Segment `number`'s framing wrote its framed file, `framed`, in `state`: to be made durable
    /// with those framed meanwhile, on a thread that this starts if none runs. Or its writing
    /// failed, which ends its framing. Returns whether the host refused the thread, which the
    /// caller is to be then.
    fn wrote(
        &self,
        state: &mut State<D::File>,
        number: SegmentId,
        framed: Result<Arc<Framed<D::File>>, Error>,
    ) -> bool {
        let framed = match framed {
            Ok(framed) => framed,
            Err(error) => {
                framing_ended(state, number, Err(&error));
                self.idle.notify(usize::MAX);
                if let Some(wake) = self.segment_written.get() {
                    wake.notify_one();
                }
                return false;
            }
        };
        state.segments.written(number, framed.clone());
        state.framing.wrote(number, framed);
        // cladefs: the uploader, which takes it now (TASK-384).
        self.idle.notify(usize::MAX);
        if let Some(wake) = self.segment_written.get() {
            wake.notify_one();
        }
        if std::mem::replace(&mut state.framing.syncing, true) {
            return false;
        }
        let syncer = self.clone();
        spawn_or_return((), move |()| syncer.make_written_durable()).is_some()
    }

    /// The thread making the segments framed durable: those written since it last did, together,
    /// until none is left, each of whose framings it ends.
    fn make_written_durable(&self) {
        let mut state = self.lock();
        let mut eio_attempts: u32 = 0;
        while !state.framing.written.is_empty() {
            let (written, since) = state.framing.take_written();
            let entries =
                state.segments.unsynced_entries(written.iter().map(|(number, _)| *number));
            let logged: Vec<bool> =
                written.iter().map(|(number, _)| state.segments.has_durable_log(*number)).collect();
            let whole = state.standing.whole();
            drop(state);
            let durable =
                whole.and_then(|()| self.make_durable(&written, &entries, &logged, since));
            state = self.lock();
            if durable.is_ok() {
                eio_attempts = 0;
            } else if let Err(ref error) = durable
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
                && is_transient_io(error)
                && (!is_eio_io(error) || eio_attempts < MAX_FRAMING_EIO_RETRIES)
            {
                if is_eio_io(error) {
                    eio_attempts += 1;
                }
                log::warn!("extent store: making framed segments durable: {error:#}: trying again");
                state.framing.put_back_written(written, since, error);
                drop(state);
                framing_retry_backoff();
                state = self.lock();
                continue;
            }
            Self::made_durable(&mut state, written, &entries, &durable);
            let excess_raw = state.segments.excess_raw_handles();
            // Notify uploader on both success and failure so `acknowledge_pending` wakes promptly
            // without blocking its poll loop (review 255 #1391).
            if let Some(wake) = self.segment_written.get() {
                wake.notify_one();
            }
            if !excess_raw.is_empty() {
                drop(state);
                let mut flushed = Vec::new();
                for (number, handle) in excess_raw {
                    match handle.file().write_back(0, u64::MAX) {
                        Ok(()) => flushed.push((number, handle)),
                        Err(err) => {
                            log::warn!(
                                "extent store: keeping framed segment {number:?} raw handle open \
                                 after write-back error: {err}"
                            );
                            drop(handle);
                        }
                    }
                }
                state = self.lock();
                for (number, _) in &flushed {
                    state.segments.release_raw_handle(*number);
                }
                // Drop handles after releasing the lock so `Cached::drop` never runs under lock.
                drop(state);
                drop(flushed);
                state = self.lock();
            }
            self.idle.notify(usize::MAX);
        }
        state.framing.syncing = false;
        self.idle.notify(usize::MAX);
    }

    /// On the caller's thread, holding `state`, as before TASK-41, if the directory's I/O is its
    /// callers' alone, or the host refuses a thread to frame on: frames the segments queued, then
    /// makes them durable together, unless a thread does already, which takes them. No framer runs
    /// meanwhile. Transient OS errors leave the failed job queued without poisoning the cell
    /// (board 15015, review 245) and return the error so waiters can retry.
    fn frame_here(&self, state: &mut State<D::File>) -> Option<Error> {
        let mut deferred = None;
        loop {
            // Always bound queued + in-flight unsynced framed segments on the caller-thread path
            // too: flush the current batch before framing more so open `Framed` FDs stay capped
            // even on the first sync (review 256 #1397, review 257 #1407).
            if matches!(state.framing.queue.front(), Some(Job::Frame(_)))
                && state.framing.pending_sync_len() >= MAX_PENDING_DURABLE_SEGMENTS
                && !self.retries_stopped()
                && state.standing.whole().is_ok()
                && !state.standing.is_closed()
            {
                if !state.framing.syncing && !state.framing.written.is_empty() {
                    if let Some(sync_err) = self.make_written_durable_here(state) {
                        deferred = Some(sync_err);
                        break;
                    }
                    continue;
                }
                deferred = state.framing.sync_error();
                break;
            }
            let Some(job) = state.framing.queue.pop_front() else {
                break;
            };
            let unframed = match job {
                Job::See(number, part) => {
                    self.see_here(state, number, part);
                    continue;
                }
                Job::Frame(unframed) => unframed,
            };
            let number = unframed.number();
            let ahead = state.segments.take_seen(number);
            let bucket_format = bucket_layout_format(self.dir.host(), self.bucket_storage);
            match state
                .standing
                .whole()
                .and_then(|()| unframed.frame_as(&*self.dir, ahead, bucket_format))
            {
                Ok(framed) => {
                    state.framing.clear_frame_requeued();
                    state.segments.written(number, framed.clone());
                    state.framing.wrote(number, framed);
                    if let Some(wake) = self.segment_written.get() {
                        wake.notify_one();
                    }
                }
                Err(error)
                    if !self.retries_stopped()
                        && state.standing.whole().is_ok()
                        && !state.standing.is_closed()
                        && is_transient_io(&error) =>
                {
                    log::warn!(
                        "extent store: framing segment {number:?} on caller thread: {error:#}: \
                         deferring retry"
                    );
                    state.framing.mark_frame_requeued(&error);
                    state.framing.queue.push_front(Job::Frame(unframed));
                    // Drop speculative look-ahead jobs queued behind the deferred frame so
                    // `wait_looked_ahead` never stalls behind a deferred `Job::Frame`
                    // (review 255 #1390).
                    state.framing.queue.retain(|job| matches!(job, Job::Frame(_)));
                    deferred = Some(error);
                    break;
                }
                Err(error) => {
                    state.framing.clear_frame_requeued();
                    framing_ended(state, number, Err(&error));
                }
            }
        }
        state.framing.running = false;
        if !state.framing.syncing && !state.framing.written.is_empty() {
            let durable_err = self.make_written_durable_here(state);
            if deferred.is_none() {
                deferred = durable_err;
            }
        }
        self.idle.notify(usize::MAX);
        deferred
    }

    /// Makes framed segments durable on the caller's thread, holding `state`; transient OS errors
    /// requeue `written` without failing the cell unless retries are stopped (board 15015,
    /// review 245).
    fn make_written_durable_here(&self, state: &mut State<D::File>) -> Option<Error> {
        let (written, since) = state.framing.take_written();
        let entries = state.segments.unsynced_entries(written.iter().map(|(number, _)| *number));
        let logged: Vec<bool> =
            written.iter().map(|(number, _)| state.segments.has_durable_log(*number)).collect();
        let whole = state.standing.whole();
        let durable = whole.and_then(|()| self.make_durable(&written, &entries, &logged, since));
        match durable {
            Err(error)
                if !self.retries_stopped()
                    && state.standing.whole().is_ok()
                    && !state.standing.is_closed()
                    && is_transient_io(&error) =>
            {
                log::warn!(
                    "extent store: making framed segments durable on caller thread: {error:#}: \
                     deferring retry"
                );
                state.framing.put_back_written(written, since, &error);
                Some(error)
            }
            durable => {
                Self::made_durable(state, written, &entries, &durable);
                state.segments.evict_excess_raw_inline();
                if let Some(wake) = self.segment_written.get() {
                    wake.notify_one();
                }
                None
            }
        }
    }

    /// Makes `written`, segments framed, the first of them written at `since`, durable together;
    /// and the entries of `entries`, segments opened, too.
    fn make_durable(
        &self,
        written: &[(SegmentId, Arc<Framed<D::File>>)],
        entries: &BTreeSet<SegmentId>,
        logged: &[bool],
        since: Instant,
    ) -> Result<(), Error> {
        let entries = !entries.is_empty();
        // cladefs: in a span of its own, as the uploader's acknowledgement of these segments waits
        // for it: a disk that stalls a sync shows as what an upload's wait waited for (board 16616).
        let span = trace::Span::start("segment.durable");
        span.run(|| {
            let written = (written, entries, logged);
            segments::make_durable(&*self.dir, self.cell, written, since)
        })
    }

    /// `written`, segments framed, were made durable together, and the entries of `entries`, or
    /// not, as `durable` says: their framings end.
    fn made_durable(
        state: &mut State<D::File>,
        written: Vec<(SegmentId, Arc<Framed<D::File>>)>,
        entries: &BTreeSet<SegmentId>,
        durable: &Result<(), Error>,
    ) {
        state.framing.finish_sync(written.len());
        if durable.is_ok() {
            state.segments.entries_synced(entries);
        }
        for (number, framed) in written {
            framing_ended(state, number, durable.as_ref().map(|()| framed));
        }
    }
}

impl<D: Dir> LocalCell<D> {
    /// cladefs: what frames the cell's segments off its commits ([`Framer`]).
    fn framer(&self) -> Framer<D> {
        let (dir, state, idle) = (self.dir.clone(), self.state.clone(), self.idle.clone());
        Framer {
            dir,
            cell: self.cell.id,
            state,
            idle,
            segment_written: self.segment_written.clone(),
            held: self.held.clone(),
            stop_retries: self.stop_retries.clone(),
            bucket_storage: self.bucket_storage,
        }
    }

    /// Registers an uploader wakeup notified whenever a closed segment finishes writing its
    /// framed file.
    pub(crate) fn wake_on_segment_written(&self, wake: Arc<tokio::sync::Notify>) {
        // Registered once when the cell's uploader opens it.
        let _ = self.segment_written.set(wake);
    }

    /// cladefs: frames `closed`, segments just closed, which `state` holds, off what closed them:
    /// a commit, a write finding no room, a closing between commits or a fork's commit, alike. Its
    /// framing writes it ([`Unframed::frame`]) and makes it durable, with the segments framed
    /// meanwhile (`segments::make_durable`, TASK-310), then ends itself, holding the state: the
    /// segment read from its framed file from now on, its raw file going once the commits its
    /// footer names are durable ([`Segments::framed`]); or the cell failed. Whatever comes next,
    /// or never does, only waits for that, as the flush of the commit that closed it, a fork, the
    /// cell's closing and [`LocalCell::close_now`] do (TASK-153.8): it ends whether or not a commit
    /// comes after (TASK-150.2), and a closing waits for every one, being counted
    /// ([`Segments::framings`], TASK-79.99). On a thread of its own, which would otherwise hold up
    /// every write and commit behind it for as long as reading, compressing, writing and syncing a
    /// segment takes (TASK-41: 67 ms under pgbench, the cell's commits' time); on the caller's,
    /// holding them up as before TASK-41, if the directory's I/O is its callers' alone
    /// ([`Dir::concurrent`], TASK-79.79), or if the host refuses a thread, rather than panic
    /// through the cell's locks, which the caller holds (TASK-79.80).
    pub(super) fn frame_behind(
        &self,
        state: &mut State<D::File>,
        closed: impl IntoIterator<Item = Unframed<D::File>>,
    ) {
        // cladefs: one framer at a time, in the order the segments closed (`wal`'s docs,
        // TASK-165.9); each segment made durable once framed, with those framed meanwhile, by
        // another thread ([`Framer`], TASK-310).
        for unframed in closed {
            state.segments.framing_begun(unframed.number());
            state.framing.queue.push_back(Job::Frame(unframed));
        }
        // Deferred caller-thread framing errors remain queued and are retried by `flush` /
        // `wait_for_writings` / `close`.
        let _ = self.kick_framing(state);
    }

    /// cladefs: has the framer look ahead at the parts of segments written whole since it last did,
    /// as they fill, behind the framings queued before them, as it frames them
    /// ([`LocalCell::frame_behind`]): its framings in place read them no more (TASK-400). A
    /// segment's framing read all of its data back as it closed, seconds after its guest wrote it,
    /// from the host's disk once the host had let its pages go, its 16 GiB at its limit in the long
    /// mode, 0.7-5.7 s with eight VMs and their bucket keeping the disk busy.
    pub(super) fn see_ahead(&self, state: &mut State<D::File>) {
        let seeing = state.segments.take_seeing();
        if seeing.is_empty() {
            return;
        }
        let jobs = seeing.into_iter().map(|(number, part)| Job::See(number, part));
        state.framing.queue.extend(jobs);
        // Deferred caller-thread framing errors remain queued for the next kick.
        let _ = self.run_framer(state);
    }

    /// cladefs: runs the framer, if none runs and it has work queued ([`LocalCell::frame_behind`]).
    fn run_framer(&self, state: &mut State<D::File>) -> Option<Error> {
        if state.framing.queue.is_empty() || std::mem::replace(&mut state.framing.running, true) {
            return None;
        }
        let framer = self.framer();
        if self.dir.concurrent() {
            let thread = framer.clone();
            if spawn_or_return((), move |()| thread.frame_queued()).is_none() {
                return None;
            }
        }
        framer.frame_here(state)
    }

    /// Kicks any queued framing or deferred durable-sync work (for example after a transient
    /// caller-thread framing failure), returning a transient error if the caller-thread path still
    /// deferred work (board 15015, review 245).
    pub(super) fn kick_framing(&self, state: &mut State<D::File>) -> Option<Error> {
        let mut deferred = self.run_framer(state);
        if !state.framing.written.is_empty() && !std::mem::replace(&mut state.framing.syncing, true)
        {
            let framer = self.framer();
            if self.dir.concurrent() {
                let thread = framer.clone();
                if spawn_or_return((), move |()| thread.make_written_durable()).is_none() {
                    return deferred;
                }
            }
            let sync_err = framer.make_written_durable_here(state);
            state.framing.syncing = false;
            self.idle.notify(usize::MAX);
            if deferred.is_none() {
                deferred = sync_err;
            }
        }
        deferred
    }

    /// cladefs: removes the files at `paths`, as nothing refers to them: logging what it can't,
    /// which opening the cell removes.
    pub(super) fn remove(&self, paths: impl IntoIterator<Item = String>) {
        for path in paths {
            if let Err(err) = self.dir.remove(&path)
                && !not_found(&err)
            {
                log::warn!("extent store: failed to remove {path}: {err}");
            }
        }
    }

    /// cladefs: the numbers of the cell's segments being framed behind what closed them
    /// ([`LocalCell::frame_behind`]): their framed files, in the cell directory already, are whole
    /// only once their framings end, their raw files holding their data meanwhile. What reads the
    /// directory beside the cell, as a test does, reads no other framed file (TASK-189).
    pub fn framing(&self) -> Vec<u64> {
        let state = self.lock();
        let framing = state.segments.framings().iter();
        let ours = framing.filter(|segment| segment.cell == self.cell.id);
        ours.map(|segment| segment.number).collect()
    }

    /// cladefs: the last commit whose segments the uploader may take: the last durable. A segment
    /// of commits a crash may lose here, acknowledged in the bucket, would leave the cell past the
    /// write-ahead log the cell opens with, which its opening reads as diverged (`ESTALE`), the
    /// commits its own (TASK-165.9). The uploader flushes before it takes them, but for commits
    /// made between.
    pub(super) fn uploadable(&self) -> u64 {
        self.durability.with(Mutex::lock).local()
    }

    /// Kicks any deferred caller-thread framing or durable-sync work on a blocking thread,
    /// returning the transient error if the caller-thread path still deferred work (review 250).
    pub(super) fn kick_deferred_framing(&self) -> Option<Error> {
        crate::upload::blocking(|| {
            let mut state = self.lock();
            self.kick_framing(&mut state)
        })
    }

    /// cladefs: waits, holding no lock, for the framings of segment `number` and those before it to
    /// end, their framed files durable, which the uploader waits for no more before it uploads
    /// them (TASK-384): fails if one failed.
    pub(super) async fn wait_framed_through(&self, number: u64) -> Result<(), Error> {
        let framing =
            |segment: &SegmentId| segment.cell == self.cell.id && segment.number <= number;
        loop {
            enum Step<W> {
                Done(Option<String>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                if !state.segments.framings().iter().any(framing) {
                    let segment = SegmentId { cell: self.cell.id, number };
                    return Step::Done(state.segments.framing_failure(segment).map(str::to_owned));
                }
                if !state.framing.running && !state.framing.syncing {
                    let err = deferred_err.unwrap_or_else(|| {
                        anyhow!("deferred framing for segment {}", Short(number))
                    });
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(Some(error)) => bail!("framing segment {}: {error}", Short(number)),
                Step::Done(None) => return Ok(()),
                Step::Err(err) => {
                    return Err(err.context(format!("framing segment {}", Short(number))));
                }
                Step::Wait(ready) => ready.await,
            }
        }
    }

    /// cladefs: waits, holding no lock, for every framing running to end, its framed file durable,
    /// or failed, which it fails then: what reads the directory beside the cell, as a test does,
    /// finds the segments framed then named their own, their raw files and logs going with the next
    /// flush, if their commits are durable. The uploader waits for no more than their framed files
    /// written (`LocalCell::closed`, TASK-384).
    pub async fn wait_framed(&self) -> Result<(), Error> {
        // Snapshot target segments BEFORE kicking under the same state lock so a permanent
        // caller-thread framing failure during the kick is still observed in `framing_failure`
        // and `standing.whole()` (review 255 #1390, review 256 #1402).
        let framing = {
            let mut state = self.state()?;
            let framing = state.segments.framings().clone();
            let deferred_err = crate::upload::blocking(|| self.kick_framing(&mut state));
            if let Some(error) =
                framing.iter().find_map(|&number| state.segments.framing_failure(number))
            {
                bail!("framing a segment: {error}");
            }
            state.standing.whole()?;
            let still_framing = framing.iter().any(|&number| state.segments.is_framing(number));
            if still_framing && !state.framing.running && !state.framing.syncing {
                let err = deferred_err.unwrap_or_else(|| anyhow!("deferred framing"));
                return Err(err.context("framing a segment"));
            }
            framing
        };
        // Wait for all snapshotted segments and the syncer thread to finish, kicking under the
        // same lock on each iteration so a deferred caller-thread job never stalls forever.
        loop {
            enum Step<W> {
                Done(Result<(), Error>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                let still_framing = framing.iter().any(|&number| state.segments.is_framing(number));
                if !still_framing && !state.framing.syncing {
                    let failed = framing
                        .iter()
                        .find_map(|&number| state.segments.framing_failure(number))
                        .map(|error| anyhow!("framing a segment: {error}"));
                    let res = match failed {
                        Some(err) => Err(err),
                        None => state.standing.whole(),
                    };
                    return Step::Done(res);
                }
                if !state.framing.running && !state.framing.syncing {
                    let err = deferred_err.unwrap_or_else(|| anyhow!("deferred framing"));
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(res) => return res,
                Step::Err(err) => return Err(err.context("framing a segment")),
                Step::Wait(ready) => ready.await,
            }
        }
    }

    /// cladefs: waits, holding no lock, until no look ahead at a part written whole is queued or
    /// reading it ([`LocalCell::see_ahead`]): the framer reads each, as its segment fills, beside
    /// what wrote it and after, whatever comes next (TASK-400). What measures the directory's I/O
    /// across an operation, as a test does, counts the operation's alone then, for none is queued
    /// but by writes (TASK-423). Packing a part looked at ahead, on the threads packing ahead,
    /// reads no file, and may run on.
    pub async fn wait_looked_ahead(&self) {
        loop {
            let wait = crate::upload::blocking(|| {
                let mut state = self.lock();
                // Any deferred framing error remains queued for the next commit/flush; look-ahead
                // cleanup below handles `Job::See` entries behind a deferred frame.
                let _ = self.kick_framing(&mut state);
                if !state.framing.looks_ahead() {
                    return None;
                }
                if !state.framing.running && !state.framing.looking {
                    // Drop any speculative look-ahead jobs stuck behind a deferred frame
                    // (review 255 #1390).
                    state.framing.queue.retain(|job| matches!(job, Job::Frame(_)));
                    return None;
                }
                Some(self.idle.listen())
            });
            match wait {
                None => return,
                Some(ready) => ready.await,
            }
        }
    }

    /// cladefs: waits, holding no lock, until the cell does nothing to its directory off its
    /// callers' threads: no segment is being framed, nor made durable, its framed file renamed its
    /// own (`segments::make_durable`); and no look ahead is queued or reading
    /// ([`LocalCell::wait_looked_ahead`]). What reads the directory beside the cell, as a test
    /// does, finds then every file it lists still there under the name listed, as after
    /// [`LocalCell::close`], until its callers, or its uploader, do something more (TASK-463).
    /// Fails if the cell failed.
    pub async fn wait_idle(&self) -> Result<(), Error> {
        let idle = |state: &State<D::File>| {
            state.segments.framings().is_empty()
                && !state.framing.syncing
                && !state.framing.looks_ahead()
        };
        loop {
            enum Step<W> {
                Done(Result<(), Error>),
                Err(Error),
                Wait(W),
            }
            let step = crate::upload::blocking(|| {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                if idle(&state) {
                    return Step::Done(state.standing.whole());
                }
                if !state.framing.running && !state.framing.syncing && !state.framing.looking {
                    let err = deferred_err.unwrap_or_else(|| anyhow!("deferred framing"));
                    return Step::Err(err);
                }
                Step::Wait(self.idle.listen())
            });
            match step {
                Step::Done(res) => return res,
                Step::Err(err) => return Err(err.context("waiting for cell idle")),
                Step::Wait(ready) => ready.await,
            }
        }
    }
}
