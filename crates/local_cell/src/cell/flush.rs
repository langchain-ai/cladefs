// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Flushing ordered commits and making their files durable.

use super::*;
use crate::timings::flush;

impl<D: Dir> LocalCell<D> {
    /// cladefs: lets go of the logs `logs` appends to of segments whose logs went (`Segments::raw`,
    /// a spare's or removed): kept until the next flush before, which an idle cell never makes,
    /// the last spare it renamed held open for good (board 14305). Its caller holds the flush's
    /// lock, which is taken before the cell's state lock.
    pub(super) fn let_logs_go(&self, logs: &mut Logs<D::File>) {
        let state = self.lock();
        logs.by_segment.retain(|segment, _| state.segments.has_log(*segment));
    }

    /// cladefs: makes the commits ordered so far durable, in order, as few syncs as they need
    /// together: their data, then their records in the logs of the segments they were made in,
    /// then the files they made unreferenced go; and the raw files and logs of the segments framed
    /// whose commits are durable. It waits for no framing (TASK-165.9).
    ///
    /// cladefs: in a span of its own, `store.flush` (`bucket_cell::trace`, TASK-258): a durable
    /// commit's, or of the commits ordered before, which a daemon's turn makes durable.
    pub async fn flush(&self) -> Result<(), Error> {
        let span = trace::Span::start("store.flush");
        span.set_cell(self.cell);
        span.run_async(async {
            // cladefs: timed, phase by phase (TASK-165.9).
            let asked = Instant::now();
            // cladefs: and its waits to run (TASK-336).
            let waits = Waits::start();
            let mut logs = self.flushing.lock().await;
            // Bound concurrent disk syncs across all cells on this host so hundreds of uploaders
            // or background flushers waking together don't explode runtime blocking threads.
            let _turn = match self.dir.host() {
                Some(host) => Some(host.flush_turns.acquire().await.expect("never closed")),
                None => None,
            };
            let mut timed = Flush::default();
            timed.phases.took(flush::WAIT, asked);
            // Its syncs on the disk, holding the thread: handed its other tasks meanwhile.
            let flushed = self.flush_locked(&mut logs, &mut timed).await;
            drop(_turn);
            drop(logs);
            timed.phases.runnable_us = waits.us();
            timings::flushed(self.cell.id, &timed);
            span.set_count(trace::COMMITS, timed.commits as u64);
            flushed?;
            // cladefs: an ephemeral cell's closed segments covered as they add up, and what they
            // let go of given back (TASK-698.2).
            if self.ephemeral.is_some() {
                self.checkpoint(false).await?;
                let punches = self.state()?.segments.take_punches();
                let deferred = self.give_back(punches);
                if !deferred.is_empty() {
                    self.lock().segments.requeue_punches(deferred);
                }
            }
            Ok(())
        })
        .await
    }

    /// [`LocalCell::flush`], holding `flushing`, and so `logs`, those of the open segment and of
    /// the segments closed since that the last flush left; timing it in `timed`.
    pub(super) async fn flush_locked(
        &self,
        logs: &mut Logs<D::File>,
        timed: &mut Flush,
    ) -> Result<(), Error> {
        let Some((durable, leaving)) = host_fs::blocking_async(|| {
            // A cell that failed or closed makes nothing more durable: once closed, its directory
            // claim has been released and another opening may own the directory (review 245).
            {
                let mut state = self.state()?;
                if state.standing.is_closed() || self.opened.with(Mutex::lock).is_none() {
                    return Ok(None);
                }
                // Retry any framing or durable-sync work deferred on the caller-thread path.
                let _ = self.kick_framing(&mut state);
            }
            // cladefs: its durability deferred, all of it made durable first, before anything of the
            // flush: no commit is durable before its cell is (board 7420). Transient OS errors stay
            // retryable without poisoning the cell (board 15015) and mark `durability` requeued so
            // callers flush before ordering more epochs (review 250 #1344); other failures fail the
            // cell.
            if let Err(err) = self.dir.settle() {
                let transient = is_transient_os_error(&err);
                let error =
                    Error::new(err).context("making the cell durable, its durability deferred");
                if transient {
                    self.durability.with(Mutex::lock).mark_requeued();
                } else {
                    self.lock().fail(&error);
                }
                return Err(error);
            }
            let batch = self.durability.with(Mutex::lock).take();
            let (durable, leaving) = match batch {
                None => {
                    let mut durability = self.durability.with(Mutex::lock);
                    durability.clear_requeued();
                    (durability.local(), None)
                }
                Some(Due { last, mut commits }) => {
                    let flushing = Flushing::of(self.dir.footprint(), &commits);
                    let records = match self.make_durable(logs, &mut commits, timed) {
                        Ok(records) => records,
                        Err(error) => {
                            let error = error.context("committing the extent store");
                            if is_transient_io(&error) {
                                flushing.keep();
                                self.durability.with(Mutex::lock).put_back(commits);
                            } else {
                                self.lock().fail(&error);
                            }
                            return Err(error);
                        }
                    };
                    self.durability
                        .with(Mutex::lock)
                        .finish(last, self.dir.host().map(Arc::as_ref));
                    drop(flushing);
                    drop(records);
                    // cladefs: the entries of the segments opened its syncs made durable: no making of
                    // them durable syncs them again (TASK-369).
                    let entries =
                        commits.iter().flat_map(|pending| &pending.entries).copied().collect();
                    self.lock().segments.entries_synced(&entries);
                    // The files the commits let go of go, once they are durable; cladefs: those of the
                    // bucket's, into the host's cache (TASK-165.8).
                    let started = Instant::now();
                    let mut leaving = Vec::new();
                    for pending in commits {
                        self.remove(pending.doomed);
                        leaving.extend(pending.leaving);
                    }
                    (last, Some((started, leaving)))
                }
            };
            Ok(Some((durable, leaving)))
        })
        .await?
        else {
            return Ok(());
        };
        if let Some((started, leaving)) = leaving {
            leave_async(&*self.dir, self.cache.as_deref(), leaving).await;
            timed.phases.took(flush::GONE, started);
        }
        // cladefs: and the raw files and logs of the segments framed, whose footers name commits
        // durable now (TASK-153.8).
        host_fs::blocking_async(|| {
            let started = Instant::now();
            let raw = self.state()?.segments.raw(durable);
            self.remove_raw(raw);
            self.let_logs_go(logs);
            timed.phases.took(flush::RAW, started);
            Ok(())
        })
        .await
    }

    /// cladefs: removes the raw files and logs of `raw`, segments framed, whose framed files, and
    /// their entries, an opening reads their commits from now: their framings made them durable
    /// before they ended (`segments::make_durable`), so that it syncs nothing, a flush's syncs
    /// waiting behind the host's disk enough (TASK-310). A log the cell wants as a spare is
    /// renamed one, rather than removed ([`spare_path`], TASK-301): the log of a segment to come,
    /// written in place, its blocks there.
    pub(super) fn remove_raw(&self, raw: Vec<(SegmentId, Option<Arc<RawFile<D::File>>>)>) {
        // Unlink each raw segment before dropping its cached handle so `Shared::closed` marks it
        // unlinked (unless still hard-linked by an in-place framed segment) and neither discards
        // needed dirty pages early nor wastes writeback I/O on a retired raw file (board 16815).
        self.remove(raw.iter().map(|(segment, _)| open_segment_path(*segment)));
        for (segment, handle) in raw {
            drop(handle);
            self.recycle_or_remove_log(segment);
        }
    }

    /// cladefs: keeps `segment`'s log as a spare if wanted, else removes it.
    fn recycle_or_remove_log(&self, segment: SegmentId) {
        let (log, spare) = (log_path(segment), spare_path(segment));
        // A log without a header of its own holds records no salt tells from a later one's.
        if self.lock().segments.wants_spare()
            && let Ok(file) = self.dir.open(&log, false)
            && let mut header = [0; LOG_HEADER]
            && file.read_at(&mut header, 0).is_ok()
            && log_salt(&header, segment).is_some()
        {
            match self.dir.rename(&log, &spare) {
                Ok(()) => {
                    self.lock().segments.spare(segment);
                    return;
                }
                Err(err) => log::warn!("extent store: keeping {log} as a spare: {err}"),
            }
        }
        self.remove([log]);
    }

    /// cladefs: creates lazily, off the cell's state lock, the log files for any segments named
    /// by `commits` not yet in `logs.by_segment` (board 11709, board 1770). Adds `LOGS` to `syncs`
    /// when any log file was created and returns those segments so [`Self::make_durable`] marks
    /// their directory entries durable after `dir.barrier()`.
    fn ensure_logs(
        &self,
        logs: &mut Logs<D::File>,
        commits: &[Pending<D::File>],
        syncs: &mut Syncs<D::File>,
    ) -> Result<(), Error> {
        for &(segment, _, _) in commits.iter().flat_map(|pending| &pending.records) {
            if logs.by_segment.contains_key(&segment) {
                continue;
            }
            let dir_format = crate::layout::format_for_dir(&*self.dir)?;
            let init = self.lock().segments.take_log_init(segment);
            match init {
                LogInit::Existing(log) => {
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(log.file, log.salt, log.encryption, dir_format),
                    );
                }
                LogInit::Reopen { salt, encryption } => {
                    let file = Arc::new(self.dir.open(&log_path(segment), false)?);
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(file, salt, encryption, dir_format),
                    );
                }
                LogInit::Create { salt, encryption, spare } => {
                    let file =
                        segments::create_log_file(&*self.dir, segment, salt, &encryption, spare)?;
                    self.lock().segments.install_log(segment, Arc::clone(&file));
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(file, salt, encryption, dir_format),
                    );
                    logs.unsynced_log_entries.push(segment);
                }
                LogInit::Missing => {
                    let log = self.lock().segments.log_file(&*self.dir, segment)?;
                    logs.by_segment.insert(
                        segment,
                        SegmentLog::new_with_format(log.file, log.salt, log.encryption, dir_format),
                    );
                }
            }
        }
        if !logs.unsynced_log_entries.is_empty() {
            syncs.dir(cell_dir(LOGS, self.cell.id));
        }
        Ok(())
    }

    /// Makes `commits`, a flush's, durable, in order: their data, and their records in the logs of
    /// the segments they were made in, open, or closed since; but for the files they made
    /// unreferenced. cladefs: it waits for no framing, those of segments the uploader closes
    /// between commits among them, which held up the turns a daemon makes its guests' commits
    /// durable in (TASK-165.9): an opening closes a segment whose framed file isn't whole again
    /// from its log. cladefs: in one sync's time, not two (TASK-301, [`LogRecord`]): commits that
    /// sealed little (`Options::held_most`) hold their runs in their records, and only the logs are
    /// synced, as a database's write-ahead log is; others' records check their runs, synced at once
    /// with them. Data first, then records, if the commits stored extents on their own, which no
    /// record checks. At once, the records go first in a directory that does one thing at a time,
    /// as crash tests' do: a crash between keeps records whose data it lost.
    fn make_durable(
        &self,
        logs: &mut Logs<D::File>,
        commits: &mut [Pending<D::File>],
        timed: &mut Flush,
    ) -> Result<Vec<(SegmentId, LogRecord)>, Error> {
        let started = Instant::now();
        timed.commits = commits.len();
        let mut syncs = Syncs::default();
        for pending in commits.iter_mut() {
            syncs.extend(std::mem::take(&mut pending.syncs));
        }
        if let Err(err) =
            self.ensure_logs(logs, commits, &mut syncs).context("appending commits' records")
        {
            commits[0].syncs.extend(syncs);
            return Err(err);
        }
        let saved_ends: Vec<(SegmentId, u64)> =
            logs.by_segment.iter().map(|(&segment, log)| (segment, log.end())).collect();
        let sealed: u64 = commits
            .iter()
            .flat_map(|pending| &pending.records)
            .map(|(_, _, contents)| LogRecord::run_bytes(contents))
            .sum();
        let result = (|| -> Result<Vec<(SegmentId, LogRecord)>, Error> {
            if self.peer_wal_capture.load(std::sync::atomic::Ordering::Acquire) {
                // Peer WAL (`Fsync::Wal`, `docs/design/peer-wal.md`): capture `Runs::Held` records
                // and any framed own extents without local `fdatasync`; durability comes from the
                // backup peer's NVMe copy or object storage.
                let records = self
                    .records(commits, Runs::Held(Default::default()))
                    .context("reading back runs for peer WAL replication")?;
                let recorded = timed.phases.took(flush::DATA, started);
                self.append_records_peer_wal(logs, &records)?;
                timed.phases.took(flush::LOGS, recorded);
                return Ok(records);
            }
            let records = if syncs.holds_own() || sealed > CHECKED_MOST.max(self.options.held_most)
            {
                syncs.extend(std::mem::take(&mut logs.unsynced));
                timed.synced = syncs.sync_files(&*self.dir)?;
                let synced = timed.phases.took(flush::DATA, started);
                syncs.sync_dirs(&*self.dir)?;
                let synced = timed.phases.took(flush::DIRS, synced);
                let records = self.records(commits, Runs::Synced)?;
                self.append_records(logs, &records)?;
                self.dir.barrier()?;
                timed.phases.took(flush::LOGS, synced);
                records
            } else {
                let hold = sealed <= self.options.held_most;
                // The raw files it leaves unsynced, the next flush syncing data syncs.
                match hold {
                    true => logs.unsynced.carry(syncs.take_cached()),
                    false => syncs.extend(std::mem::take(&mut logs.unsynced)),
                }
                let runs =
                    if hold { Runs::Held(Default::default()) } else { Runs::Checked(Vec::new()) };
                let records =
                    self.records(commits, runs).context("reading back the runs commits sealed")?;
                let recorded = timed.phases.took(flush::DATA, started);
                // What is synced beside the records: the directories alone, if they hold the runs.
                let sync_data = || -> Result<FileSyncs, Error> {
                    let synced =
                        if hold { FileSyncs::default() } else { syncs.sync_files(&*self.dir)? };
                    syncs.sync_dirs(&*self.dir)?;
                    Ok(synced)
                };
                // Nothing beside the records, as a commit's when the segment holds the runs: no
                // thread.
                timed.synced = match syncs.holds_any(!hold) {
                    true => self.at_once(|| self.append_records(logs, &records), sync_data)?,
                    false => self.append_records(logs, &records).map(|()| FileSyncs::default())?,
                };
                self.dir.barrier()?;
                timed.phases.took(flush::LOGS, recorded);
                records
            };
            Ok(records)
        })();
        let records = match result {
            Ok(records) => records,
            Err(err) => {
                // Restore all pending syncs and segment log offsets so a retry on a transient
                // failure syncs everything and rewrites records from the exact pre-batch offsets
                // (board 15015).
                commits[0].syncs.extend(syncs);
                for (segment, end) in saved_ends {
                    if let Some(log) = logs.by_segment.get_mut(&segment) {
                        log.rewind(end);
                    }
                }
                return Err(err);
            }
        };
        // cladefs: the logs of segments whose logs went: no commit made in them is still to come.
        // Those of segments closed since stay, with where their records end, which their files'
        // sizes don't say of spares (TASK-301): a flush may yet append commits made in them before
        // they closed, as one taking those ordered as the uploader closed the segment does.
        let mut state = self.lock();
        let created_logs = std::mem::take(&mut logs.unsynced_log_entries);
        if !created_logs.is_empty() {
            state.segments.log_entries_synced(&created_logs);
        }
        logs.by_segment.retain(|segment, _| state.segments.has_log(*segment));
        Ok(records)
    }

    /// cladefs: runs `first`, and `then`, at once, `then` on a thread of the pool's, if one is
    /// free, as one of the helpers every flush of the process shares (`durability::HELPERS`); or in
    /// turn, on this thread, if none is, or the directory does one thing at a time.
    fn at_once<T: Send + 'static>(
        &self,
        first: impl FnOnce() -> Result<(), Error>,
        then: impl Fn() -> Result<T, Error> + Sync,
    ) -> Result<T, Error> {
        let helper = crate::durability::Helpers::take(1);
        if !self.dir.concurrent() || helper.count() == 0 {
            first()?;
            return then();
        }
        // `then`, run once: by the helper, if it begins first, or after `first`.
        let taken = std::sync::atomic::AtomicBool::new(false);
        let once = || (!taken.swap(true, std::sync::atomic::Ordering::AcqRel)).then(&then);
        let ((done, mine), theirs) = crate::pool::help(1, &once, || (first(), once()));
        let other = mine.or(theirs.into_iter().flatten().next()).expect("`then`, run once");
        done.and(other)
    }

    /// cladefs: the records of `commits`, a flush's, by the segments they were made in, in order:
    /// each the commit's contents, and what `runs` says of the runs it sealed ([`LogRecord`]);
    /// cladefs: of a commit spanning segments, one in each, in their order (TASK-92.41).
    fn records(
        &self,
        commits: &[Pending<D::File>],
        runs: Runs,
    ) -> Result<Vec<(SegmentId, LogRecord)>, Error> {
        let mut raw: Option<(SegmentId, Arc<D::File>)> = None;
        let mut scratch = Vec::new();
        let mut records = Vec::with_capacity(commits.len());
        let spanned = commits.iter().flat_map(|pending| &pending.records);
        for (segment, _, contents) in spanned {
            let record = match runs {
                Runs::Synced => LogRecord { contents: contents.clone(), runs: Runs::Synced },
                Runs::Checked(_) | Runs::Held(_) => {
                    let file = match &raw {
                        Some((at, file)) if at == segment => file.clone(),
                        _ => {
                            let file = self.lock().segments.raw_file(&*self.dir, *segment)?;
                            raw = Some((*segment, file.clone()));
                            file
                        }
                    };
                    LogRecord::of_with_scratch(
                        contents.clone(),
                        &*file,
                        matches!(runs, Runs::Held(_)),
                        &mut scratch,
                    )?
                }
            };
            records.push((*segment, record));
        }
        Ok(records)
    }

    /// cladefs: appends `records` to the logs of their segments, each segment's at once, and syncs
    /// them.
    fn append_records(
        &self,
        logs: &mut Logs<D::File>,
        records: &[(SegmentId, LogRecord)],
    ) -> Result<(), Error> {
        let mut at = 0;
        while at < records.len() {
            let segment = records[at].0;
            let run = records[at..].iter().take_while(|(of, _)| *of == segment).count();
            let log = match logs.by_segment.entry(segment) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let log = self.lock().segments.log_file(&*self.dir, segment)?;
                    let dir_format = crate::layout::format_for_dir(&*self.dir)?;
                    entry.insert(SegmentLog::new_with_format(
                        log.file,
                        log.salt,
                        log.encryption,
                        dir_format,
                    ))
                }
            };
            // Salted as its log's (`wal::LOG_MAGIC`); cladefs: MACed (TASK-411.5).
            let appended = records[at..at + run].iter().map(|(_, record)| record);
            log.append(appended).context("appending commits' records")?;
            at += run;
        }
        Ok(())
    }

    /// Peer WAL variant of [`Self::append_records`]: appends `Runs::Held` records without calling
    /// local `fdatasync`, captures framed own extents, and queues [`crate::peer_wal::ReplicaRecord`]s
    /// into `self.peer_wal_outbox`.
    fn append_records_peer_wal(
        &self,
        logs: &mut Logs<D::File>,
        records: &[(SegmentId, LogRecord)],
    ) -> Result<(), Error> {
        let mut staged: Vec<Arc<crate::peer_wal::ReplicaRecord>> =
            Vec::with_capacity(records.len());
        let mut at = 0;
        while at < records.len() {
            let segment = records[at].0;
            let run = records[at..].iter().take_while(|(of, _)| *of == segment).count();
            let log = match logs.by_segment.entry(segment) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let log = self.lock().segments.log_file(&*self.dir, segment)?;
                    let dir_format = crate::layout::format_for_dir(&*self.dir)?;
                    entry.insert(SegmentLog::new_with_format(
                        log.file,
                        log.salt,
                        log.encryption,
                        dir_format,
                    ))
                }
            };
            let slice = &records[at..at + run];
            let (mut header, framed_list) = log
                .append_no_sync(segment, slice.iter().map(|(_, record)| record))
                .context("appending commits' records for peer WAL")?;
            for ((_, record), framed_record) in slice.iter().zip(framed_list) {
                let commit_raw = record
                    .contents
                    .continued
                    .as_ref()
                    .map(|c| c.commit)
                    .or_else(|| record.contents.commits.last().copied());
                let commit_seq = commit_raw.map_or(0, extent_frame::segment::epoch_of);
                let mut own_extents = Vec::new();
                for &(sequence, _) in &record.contents.own {
                    let extent = ExtentId { cell: self.cell.id, sequence };
                    let path = extent_path(extent);
                    let file = self
                        .dir
                        .open(&path, false)
                        .with_context(|| format!("opening own extent {path} for peer WAL"))?;
                    let len = usize::try_from(file.size()?)
                        .context("own extent length overflows usize")?;
                    let mut bytes = vec![0u8; len];
                    if !bytes.is_empty() {
                        file.read_at(&mut bytes, 0)?;
                    }
                    own_extents.push((extent.sequence, bytes));
                }
                let log_header = std::mem::take(&mut header);
                // A record with `continued.is_some()` is a non-final fragment of a commit
                // spanning segments; `durable_through` must not advance until the final fragment
                // (`continued.is_none()`) is ACKed (review #1540 #6488).
                let completes_commit = record.contents.continued.is_none();
                staged.push(Arc::new(crate::peer_wal::ReplicaRecord {
                    commit_seq,
                    segment: segment.number,
                    log_header,
                    framed_record,
                    own_extents,
                    completes_commit,
                }));
            }
            at += run;
        }
        if !staged.is_empty() {
            let mut outbox =
                self.peer_wal_outbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            outbox.extend(staged);
        }
        Ok(())
    }

    /// cladefs: waits, holding no lock, for the framings of `segments` to write their framed files,
    /// or end, each of which ends itself ([`LocalCell::frame_behind`]): fails if one failed. Not
    /// for them to make the framed files durable, which the uploader waits for no more (TASK-384).
    pub(super) async fn wait_for_writings(
        &self,
        segments: impl IntoIterator<Item = SegmentId>,
    ) -> Result<(), Error> {
        let segments: Vec<SegmentId> = segments.into_iter().collect();
        // Kick any caller-thread framing work deferred by a prior transient failure; if it still
        // fails transiently with no background thread running, surface that error to the caller so
        // it can back off and retry instead of hanging on `idle` (board 15015, review 245).
        let deferred_err = crate::upload::blocking(|| {
            let mut state = self.lock();
            self.kick_framing(&mut state)
        });
        if let Some(err) = deferred_err
            && segments.iter().any(|&number| self.lock().segments.is_writing(number))
        {
            return Err(err);
        }
        let state = self
            .lock_when(|state| !(segments.iter().any(|&number| state.segments.is_writing(number))))
            .await;
        match segments.iter().find_map(|&number| state.segments.framing_failure(number)) {
            Some(error) => bail!("framing a segment: {error}"),
            None => Ok(()),
        }
    }

    /// cladefs: whether commits ordered are not durable yet, which [`LocalCell::flush`] makes
    /// durable: waiting for a flush to take them, or taken by one in flight, which a flush waits
    /// for. Those taken counted not, a daemon's turn finding none took commits for durable that
    /// weren't, a flush of the uploader's in flight (TASK-165.9).
    pub fn flush_pending(&self) -> bool {
        self.durability.with(Mutex::lock).pending()
    }

    /// cladefs: a listener told once a commit is ordered after it was made: listened for before
    /// looking at [`LocalCell::flush_pending`], it misses none ordered after the look.
    pub fn listen_ordered(&self) -> event_listener::EventListener {
        self.ordered.listen()
    }

    /// Highest commit epoch already durable on local disk.
    pub(crate) fn local_durable(&self) -> u64 {
        self.durability.with(Mutex::lock).local()
    }

    /// Makes a cell directory whose durability was deferred (board 7420) durable on disk before
    /// acknowledging any commit or sync at rest, matching [`LocalCell::flush`] without syncing
    /// raw segment logs. Fast-paths to zero locks/I/O once settled or on non-deferred cells.
    pub async fn settle_deferred(&self) -> Result<(), Error> {
        if !self.dir.made_deferred() {
            return Ok(());
        }
        {
            let state = self.state()?;
            if state.standing.is_closed() || self.opened.with(Mutex::lock).is_none() {
                return Ok(());
            }
        }
        let settled = host_fs::blocking_async(|| self.dir.settle()).await;
        if let Err(err) = settled {
            let transient = is_transient_os_error(&err);
            let error = Error::new(err).context("making the cell durable, its durability deferred");
            if transient {
                self.durability.with(Mutex::lock).mark_requeued();
            } else {
                self.lock().fail(&error);
            }
            return Err(error);
        }
        Ok(())
    }
}
