// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A cell's segments (see the crate's docs): those it tracks, each where it is in its life
//! ([`Phase`]), with the bytes of extents' data it holds; the open segment's closing, its footer
//! of what the commits since it opened changed, each footer following the one before; cladefs: a
//! closed segment's data framed, with its footer, off the commit that closed it, its log of the
//! commits in it going with its raw data (TASK-165.9).

use crate::cell::{Options, Usage};
use crate::dir::{Dir, File};
use crate::durability::Syncs;
use crate::extents::Extents;
use crate::framed::{Files, Framed, Source, read_parts};
use crate::framing::{self, Look, Looked, Seen};
use crate::held::Hold;
use crate::layout::{
    Change, Data, EXTENTS, LOGS, OPEN_SEGMENTS, Piece, SEGMENTS, SPARE, SegmentId, cell_dir,
    extent_path, framing_path, held_frees, log_path, open_segment_path, parse_number, segment_path,
    spare_path,
};
use crate::raw::{RawEncryption, RawFile};
use crate::timings::{self, Timing, durable, framing as framing_phase};
use crate::wal::{LogHeader, log_header_as, new_salt};
use anyhow::{Context as _, Error, anyhow, bail, ensure};
use bucket_cell::keys::Ring;
use extent_device::ExtentId;
use extent_frame::segment::{Chain, Contents, Continued, Footer, NewVersion, epoch_of};
use extent_frame::{Keys as _, PART};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// cladefs: the bytes of a sector of an open segment, whose raw file an encrypted cell encrypts a
/// sector at a time, AES-256-XTS, the sector its tweak (doc-16, TASK-411.5, [`crate::raw`]):
/// which takes no reading, modifying and writing again only if what reaches the segment is whole
/// sectors, at offsets in it and of lengths that are multiples of this (TASK-411.8).
pub(crate) use crate::raw::SECTOR;

/// cladefs: the error of `len` bytes at `offset` that are not whole sectors ([`SECTOR`]), going to
/// the open segment: a write of an extent stored in segments, `offset` in the extent, as its seal
/// copies it whole, from its start; or what a write, or a seal, takes of the segment, `offset` in
/// it. Refused before anything is written (TASK-411.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{len} bytes at {offset}: not whole sectors of {SECTOR} bytes, as an open segment takes")]
pub struct Unsectored {
    pub offset: u64,
    pub len: u64,
}

impl Unsectored {
    /// Fails unless `len` bytes at `offset` are whole sectors.
    pub(crate) fn check(offset: u64, len: u64) -> Result<(), Self> {
        if offset.is_multiple_of(SECTOR) && len.is_multiple_of(SECTOR) {
            Ok(())
        } else {
            Err(Self { offset, len })
        }
    }
}

/// cladefs: how many full segments filled between commits (`Phase::Full`) keep their raw file
/// handles open for fast look-ahead before older full segments close their handles and reopen on
/// demand; full segments drop their log handles immediately (`Segments::log_file` reopens on
/// demand). Counted in `cladefsd::CELL_OPEN_FILES_BESIDE` (board 12887).
const FULL_OPEN_LIMIT: usize = 2;

/// A successor open segment prepared on disk by [`Segments::prepare_next`] before committing state
/// mutations (board 15015, review 245).
pub(crate) struct PreparedOpen<F> {
    next: SegmentId,
    salt: u64,
    phase: Phase<F>,
    encryption: Arc<RawEncryption>,
}

/// Where a segment the cell tracks is in its life.
enum Phase<F> {
    /// Taking writes, in its raw file; cladefs: its commits recorded in its log, created lazily on
    /// first flush (TASK-165.9, board 11709).
    Open { raw: Arc<RawFile<F>> },
    /// cladefs: filled between commits, taking no more writes, which go to the next: the next
    /// commit seals in place what is one run in it, and closes it, its footer naming those runs as
    /// the commit's, which the segments after it go on with, after what the commits before made in
    /// it, as `window` folds them (TASK-92.41). At most [`FULL_OPEN_LIMIT`] full segments keep
    /// `raw` open (none keep `log` open); excess full segments reopen on demand (board 12887).
    Full { raw: Option<Arc<RawFile<F>>>, encryption: Arc<RawEncryption>, window: Window },
    /// cladefs: closed by commit `last`, its data being framed off the commit, on a thread of its
    /// own, which ends the framing itself ([`Segments::framed`], TASK-153.8): read from its raw
    /// file (held strongly until the raw file retires so dirty `PageCache` pages from `hold = true`
    /// commits cannot be silently discarded by `Shared::closed` if a transient `ENOSPC` hits while
    /// framing out-of-place, board 16815; bounded by pending durable segments) until then; its
    /// commits' records still appended to its log by the flushes that make them durable, which wait
    /// for no framing (TASK-165.9). cladefs: its framed file `written`, whole, once the framing
    /// wrote it, being made durable then, which the uploader waits for no more (TASK-384): the
    /// bucket's object is what makes its commits durable, its raw file and log holding them here
    /// until it is.
    Framing {
        raw: Option<Arc<RawFile<F>>>,
        encryption: Arc<RawEncryption>,
        last: u64,
        written: Option<Arc<Framed<F>>>,
    },
    /// cladefs: its framing failed, which failed the cell: read from its raw file (held strongly
    /// if open, else reopened on demand).
    Failed { raw: Option<Arc<RawFile<F>>>, encryption: Arc<RawEncryption>, error: String },
    /// Closed, a segment of the write-ahead log until acknowledged in the bucket (or covered by
    /// an ephemeral cell's local checkpoint). Its framed file, if open, is among those kept open
    /// (`Segments::files`).
    Closed,
}

/// cladefs: a segment's log, and the salt of its records, its header's (`wal::log_header`);
/// cladefs: and what MACs them, its raw file's encryption (TASK-411.5).
pub(crate) struct Log<F> {
    pub file: Arc<F>,
    pub salt: u64,
    pub encryption: Arc<RawEncryption>,
}

impl<F> Clone for Log<F> {
    fn clone(&self) -> Self {
        Self { file: self.file.clone(), salt: self.salt, encryption: self.encryption.clone() }
    }
}

/// cladefs: lifecycle of a segment's lazily-created log file handle (board 11709, board 12887).
enum LogState<F> {
    /// Log file has not yet been created on disk (created lazily on first flush).
    Uncreated,
    /// Log file exists on disk and its handle is kept open (only while `Phase::Open`).
    Open(Arc<F>),
    /// Log file exists on disk, but its handle was dropped when the segment filled or closed to
    /// bound open FDs (board 12887); reopen off `LocalCell::state` lock on demand.
    Closed,
}

/// cladefs: a segment's log metadata and lazily-created file (board 11709, board 1770,
/// board 12887). Created off `LocalCell::state` lock by the first flush that appends records to
/// this segment, reusing a spare log when one is available, its open handle dropped on fill/close,
/// and cleared only when [`Segments::raw`] retires the segment's raw file and log.
struct LogSlot<F> {
    salt: u64,
    encryption: Arc<RawEncryption>,
    state: LogState<F>,
    entry_synced: bool,
}

impl<F> LogSlot<F> {
    /// Drops the cached open log handle once the segment leaves `Phase::Open` (board 12887),
    /// remembering whether the log file already exists on disk.
    fn drop_handle(&mut self) {
        if matches!(self.state, LogState::Open(_)) {
            self.state = LogState::Closed;
        }
    }
}

/// cladefs: what a flush needs to obtain a segment's log off the cell's state lock
/// ([`Segments::take_log_init`], board 11709, board 12887).
pub(crate) enum LogInit<F> {
    /// Already created and open for this segment.
    Existing(Log<F>),
    /// Already created on disk, handle dropped to bound FDs (board 12887): reopen off lock.
    Reopen { salt: u64, encryption: Arc<RawEncryption> },
    /// Not yet created: create (or recycle `spare`), write and sync its salted header, then install.
    Create { salt: u64, encryption: Arc<RawEncryption>, spare: Option<SegmentId> },
    /// Not tracked with a live log slot: open from disk if still present.
    Missing,
}

/// Upper bound on bytes that one segment [`Window`] can add to an ephemeral cell's next
/// `local-checkpoint` rewrite (board 14993, review 484 #3060).
fn window_checkpoint_growth(window: &Window) -> u64 {
    let extents = (window.sealed.len() as u64)
        .saturating_add(window.continued.as_ref().map_or(0, |c| c.extents.len() as u64));
    let frees = window.frees.len() as u64;
    let root = window.root.as_ref().map_or(0, |r| r.len() as u64);
    if extents == 0 && frees == 0 && root == 0 {
        return 0;
    }
    crate::wal::CHECKPOINT_SEGMENT_BOUND
        .saturating_add(extents.saturating_mul(crate::wal::CHECKPOINT_ENTRY_BOUND))
        .saturating_add(frees.saturating_mul(crate::wal::CHECKPOINT_FREE_BOUND))
        .saturating_add(root)
}

/// A segment the cell tracks.
struct Segment<F> {
    phase: Phase<F>,
    /// cladefs: its log metadata and lazily-created file, kept until [`Segments::raw`] retires it.
    log: Option<LogSlot<F>>,
    /// The bytes of its data.
    len: u64,
    /// The bytes its file takes.
    size: u64,
    /// The bytes of extents' data it holds: pieces of extents not freed.
    live: u64,
    /// The writes to it in progress, and the bytes they reserved: neither live nor dead yet.
    writers: u64,
    pending: u64,
    /// cladefs: the sealed extents the cell holds whose data is in it: what is read in the bucket
    /// once it is acknowledged there, found without going through every extent the cell holds
    /// (TASK-165.8).
    sealed: HashSet<ExtentId>,
    /// cladefs: the bytes of its raw file, from its start, whose writing back has begun, as the
    /// writes to it while open end, and of those, the bytes waited for ([`Segments::write_behind`],
    /// TASK-221).
    written_behind: u64,
    written_back: u64,
    /// cladefs: what its parts' looks ahead saw, for its framing, until it takes them
    /// ([`Segments::see`], TASK-400).
    ahead: Option<Ahead>,
    /// cladefs: its key in the bucket, once its uploader's writer acknowledged it there: it leaves
    /// the cell for the host's cache of objects once no extent's data is in it here (TASK-165.8),
    /// if the object there is its framed file, not stamped anew after a takeover (TASK-165.9).
    acknowledged: Option<Option<String>>,
}

impl<F> Segment<F> {
    fn new(phase: Phase<F>, live: u64) -> Self {
        let (len, size, writers, pending) = (0, 0, 0, 0);
        // cladefs: looked at ahead, encrypted (TASK-411.23, TASK-421).
        let ahead = Some(Ahead::default());
        Self {
            phase,
            log: None,
            len,
            size,
            live,
            writers,
            pending,
            sealed: HashSet::new(),
            written_behind: 0,
            written_back: 0,
            ahead,
            acknowledged: None,
        }
    }

    /// cladefs: a new segment, open, holding nothing yet, with its log metadata ready for lazy
    /// creation on first flush (board 11709): looked at ahead for its framing, for ephemeral cells
    /// too since board 6905 frames ephemeral segments in place (`framing::see_raw`, board 11365).
    fn new_in(
        phase: Phase<F>,
        _ephemeral: bool,
        salt: u64,
        encryption: Arc<RawEncryption>,
    ) -> Self {
        Self {
            log: Some(LogSlot {
                salt,
                encryption,
                state: LogState::Uncreated,
                entry_synced: false,
            }),
            ..Self::new(phase, 0)
        }
    }

    /// A write of `len` bytes at `at` in it is done, `live` of them holding extents' data: returns
    /// whether none is in progress in it any more. cladefs: its parts it made whole wait for a look
    /// ahead, in `seeing` ([`Segments::see`]).
    fn done(&mut self, (at, len): (u64, u64), live: u64, seeing: &mut Vec<u64>) -> bool {
        self.writers -= 1;
        self.pending -= len;
        self.live += live;
        self.ended(at, len, seeing);
        self.writers == 0
    }

    /// cladefs: the `len` bytes at `at` in it are written, by a write that ended or an append: the
    /// parts this made whole, all their bytes written, which change no more, wait for a look ahead,
    /// in `seeing`, if its framing is yet to take its looks (TASK-400).
    fn ended(&mut self, at: u64, len: u64, seeing: &mut Vec<u64>) {
        if let Some(ahead) = &mut self.ahead {
            seeing.extend(ahead.ended(at, len));
        }
    }

    /// Whether reaping lets it go: no extent's data is in it, nor write in progress, and it is
    /// closed and acknowledged in the bucket (or covered by an ephemeral cell's local checkpoint):
    /// the write-ahead log holds the rest (TASK-165.9, board 6905).
    fn is_empty(&self) -> bool {
        matches!(self.phase, Phase::Closed)
            && self.acknowledged.is_some()
            && self.live == 0
            && self.writers == 0
    }

    /// cladefs: panics unless what it counts of itself, segment `number`, is what it holds
    /// (TASK-160.16): `pieces` of extents' data, and the sealed extents `sealed`.
    #[cfg(any(test, feature = "audit"))]
    fn audit(&self, number: SegmentId, pieces: &[Piece], sealed: &BTreeSet<ExtentId>) {
        for piece in pieces {
            assert!(piece.offset + piece.len <= self.len, "{piece:?} past {number:?}'s data");
        }
        let live: u64 = pieces.iter().map(|piece| piece.len).sum();
        assert_eq!(self.live, live, "the bytes of extents' data {number:?} holds");
        assert!(self.writers > 0 || self.pending == 0, "{number:?}, pending, unwritten");
        let seated: BTreeSet<ExtentId> = self.sealed.iter().copied().collect();
        assert_eq!(&seated, sealed, "the extents sealed in {number:?}");
        if !matches!(self.phase, Phase::Closed) {
            assert_eq!(self.size, self.len, "{number:?}'s raw file, its data");
        }
    }
}

/// The segments a cell tracks: those its extents' data is in, its own, taking writes or not,
/// and those it inherited that it holds otherwise than the state it shares does, having let
/// extents in them go. It holds the others, untracked, as that state does. Its own segments' files
/// it keeps open itself: the open segment's, and one's being framed, which their phases hold, and
/// closed ones', at most `Options::open_files` but for those reads use, the least lately read
/// closing as more open.
///
/// One segment is open, which writes go to. It closes at a commit, or between commits, its footer
/// what the commits since it opened changed ([`Window`]); and another opens. Its footer follows
/// the one closed before it, as the chain of the footers' writer stamps it. cladefs: filled between
/// commits, it waits, full, for the next commit, which closes it, sealing in place what is one run
/// in it (TASK-92.41).
pub(crate) struct Segments<F> {
    tracked: BTreeMap<SegmentId, Segment<F>>,
    /// cladefs: those reaping lets go of ([`Segment::is_empty`]), but for those kept: so that a
    /// commit looks over them alone, not every segment the cell tracks, thousands as it grows
    /// (TASK-92.16).
    empty: BTreeSet<SegmentId>,
    /// The segment taking writes.
    open: SegmentId,
    /// cladefs: the bytes of its data as of the last commit: those after, the writes since
    /// ([`Segments::filling`]).
    committed_len: u64,
    /// cladefs: those filled since the last commit, oldest first, which the next closes
    /// ([`Phase::Full`]): the first alone may hold commits, those made before it filled.
    full: Vec<SegmentId>,
    /// cladefs: subset of `full` whose `Phase::Full::raw` handle is still open (`Some`), tracked
    /// separately so eviction in [`Segments::fill`] is O(1) rather than scanning every prior
    /// evicted full segment (review 949 #5463).
    full_open: BTreeSet<SegmentId>,
    /// Incremental sum of `window_checkpoint_growth` over all windows in `full` so
    /// [`Segments::pending_checkpoint_growth`] is O(1) (board 14993, review 484 #3060).
    full_checkpoint_growth: u64,
    /// When it opened.
    opened: Instant,
    /// When data was last written to the open segment (hotbed question 534).
    last_written: Option<Instant>,
    /// Whether the next commit closes it, whatever it holds.
    close_wanted: bool,
    /// cladefs: the versions the next commit cuts at its end, which close the open segment
    /// (TASK-476).
    cutting: Vec<NewVersion>,
    /// What the commits since it opened changed, which its footer records.
    window: Window,
    /// cladefs: the chain of the footers' writer, the writer of the cell in object storage, as the
    /// cell opened, which stamps each footer with its place: its number, its writer's epoch
    /// and its floor of the cell's next sequence number. Without one, the footers are of epoch 0,
    /// numbered on from the segment open as the cell was opened, one for each segment closed.
    chain: Chain,
    /// The closed segments' framed files kept open.
    files: Files<SegmentId, F>,
    /// Whether the open segment was written since the last commit, which syncs it.
    written: bool,
    /// cladefs: the raw files of the segments closed since the last commit, written since the one
    /// before, which the next commit's flush syncs (TASK-165.9); and those filled since, which the
    /// commit closing them seals extents in (TASK-92.41). Synced by path with a `Weak` handle so
    /// closing many filled segments never holds unbounded raw FDs (board 12887).
    closed_unsynced: Vec<(String, std::sync::Weak<F>)>,
    /// Whether a segment closed since the last commit, which syncs the directory of open segments,
    /// the next's raw file's entry. cladefs: its framed file's, its framing makes durable
    /// (`make_durable`, TASK-310); its log's, the flush creating it syncs (board 11709).
    closed_since: bool,
    /// cladefs: the segments whose framings are running, each of which ends itself (TASK-153.8).
    framing: BTreeSet<SegmentId>,
    /// cladefs: the segments opened whose raw files' entries no sync has made durable since
    /// ([`Segments::unsynced_entries`], TASK-310, board 11709).
    unsynced_entries: BTreeSet<SegmentId>,
    /// cladefs: the segments framed whose raw files and logs are still there, each with the last
    /// commit its footer names: they go once that commit is durable, so that an opening finding it
    /// not durable closes the segment again from them (`wal::recover`, TASK-92.16, TASK-165.9).
    raw: Vec<(u64, SegmentId)>,
    /// cladefs: open raw handles retained for framed-but-unflushed segments in `raw`, bounded to
    /// [`FULL_OPEN_LIMIT`] by off-lock writeback/eviction in `make_written_durable` and tracked in
    /// a map so lookup, eviction, and retirement stay O(log k) (board 16815, review 949 #5463).
    raw_open: BTreeMap<SegmentId, Arc<RawFile<F>>>,
    /// cladefs: the spare logs, by the segments they were the logs of ([`spare_path`]), which the
    /// next segments' logs are, rather than files made anew (TASK-301).
    spares: Vec<SegmentId>,
    /// cladefs: what the salts of the logs this opening of the cell makes are of ([`new_salt`]).
    lifetime: u64,
    /// cladefs: the cell's keys, which its segments are framed and read under (TASK-411.3).
    keys: Arc<Ring>,
    /// cladefs: the parts of segments written whole since the cell last took them, to look at
    /// ahead of their framings ([`Segments::take_seeing`], TASK-400).
    seeing: Vec<(SegmentId, u64)>,
    /// cladefs: whether its cell is ephemeral (doc-25, TASK-698.2, board 6905): segments closed
    /// frame in place as `Encryption::Sectors` without compression and are read sector-by-sector
    /// so freed runs can be punched in place once covered by a local checkpoint.
    ephemeral: bool,
    /// cladefs: the runs of acknowledged ephemeral segments let go of, to give back
    /// ([`Segments::take_punches`]).
    punches: Vec<(SegmentId, u64, u64)>,
}

/// cladefs: how many spare logs a cell keeps ([`Segments::spare`]).
const SPARES: usize = 2;

/// cladefs: a segment the cell let go of, no extent being in it any more, acknowledged in the
/// bucket (or covered by an ephemeral cell's local checkpoint), with its key there if its file is
/// the object there, which goes into the host's cache (TASK-165.8).
pub(crate) type Reaped = (SegmentId, Option<String>);

impl<F: File> Segments<F> {
    /// The segments of `cell`, opened as of commit `epoch`: those of its write-ahead log (and, for
    /// ephemeral cells, acknowledged segments covered by its local checkpoint), `tracked`, each
    /// with the bytes of extents' data it holds and whether it is already acknowledged, whose
    /// files must be there; and another, open, `next`, past them, whose raw file and log are made,
    /// their entries durable. Its footer, and those after it, `chain` stamps. At most `open_files`
    /// of their files stay open between reads. cladefs: framed and read under `keys`, the cell's
    /// (TASK-411.3, board 6905).
    pub fn open<D: Dir<File = F>>(
        dir: &D,
        (cell, tracked): (u64, BTreeMap<SegmentId, (u64, bool)>),
        (epoch, next, chain): (u64, u64, Chain),
        (open_files, keys): (usize, Arc<Ring>),
        ephemeral: bool,
    ) -> Result<Self, Error> {
        let mut segments = BTreeMap::new();
        for (id, (live, acked)) in tracked {
            ensure!(id.cell == cell, "{id:?} is another cell's");
            let path = segment_path(id);
            let file = dir.open(&path, true).with_context(|| format!("segment {path}"))?;
            // cladefs: its trailer and table, a block, not its footer (TASK-92.16).
            let parts = read_parts(&file, &keys.of(cell))?
                .ok_or_else(|| anyhow!("{path} is not a whole framed file"))?;
            if ephemeral {
                ensure!(
                    matches!(parts.frame.encryption, extent_frame::Encryption::Sectors { .. }),
                    "ephemeral segment {path} is not sector-encrypted"
                );
            }
            let segment = Segment {
                len: parts.frame.data_len,
                size: parts.frame.size(),
                ahead: None,
                acknowledged: acked.then_some(None),
                ..Segment::new(Phase::Closed, live)
            };
            segments.insert(id, segment);
        }
        Self::opened(dir, (cell, segments), (epoch, next, chain), (open_files, keys), ephemeral)
    }

    /// cladefs: the segments `segments` of `cell`, as their opening found them, with another, open,
    /// `next`, past them, as [`Segments::open`] says; ephemeral, if `ephemeral` (TASK-698.2).
    fn opened<D: Dir<File = F>>(
        dir: &D,
        (cell, mut segments): (u64, BTreeMap<SegmentId, Segment<F>>),
        (epoch, next, chain): (u64, u64, Chain),
        (open_files, keys): (usize, Arc<Ring>),
        ephemeral: bool,
    ) -> Result<Self, Error> {
        let open = SegmentId { cell, number: next };
        let logs = dir.list(&cell_dir(LOGS, cell))?;
        let spared =
            logs.iter().filter_map(|name| name.strip_prefix(SPARE)).filter_map(parse_number);
        let spares: Vec<_> = spared.map(|number| SegmentId { cell, number }).collect();
        let lifetime = {
            let mut bytes = [0; 24];
            for (at, word) in [cell, epoch, next].into_iter().enumerate() {
                bytes[at * 8..][..8].copy_from_slice(&word.to_le_bytes());
            }
            rapidhash::rapidhash(&bytes)
        };
        let salt = new_salt(lifetime, open);
        let (dek, key) = keys.try_encrypting()?;
        let (phase, encryption) = create_open(dir, open, (&dek, key))?;
        dir.sync_dir(&cell_dir(OPEN_SEGMENTS, cell))?;
        segments.insert(open, Segment::new_in(phase, ephemeral, salt, encryption));
        // cladefs: a kept one no extent is in, reaping lets go of (TASK-698.2).
        let empty = segments.iter().filter(|(_, segment)| segment.is_empty());
        let empty = empty.map(|(&number, _)| number).collect();
        Ok(Self {
            tracked: segments,
            empty,
            open,
            committed_len: 0,
            full: Vec::new(),
            full_open: BTreeSet::new(),
            full_checkpoint_growth: 0,
            opened: Instant::now(),
            last_written: None,
            close_wanted: false,
            cutting: Vec::new(),
            window: Window::starting(cell, epoch + 1),
            chain,
            files: Files::new(open_files),
            written: false,
            closed_unsynced: Vec::new(),
            closed_since: false,
            framing: BTreeSet::new(),
            unsynced_entries: BTreeSet::new(),
            raw: Vec::new(),
            raw_open: BTreeMap::new(),
            spares,
            lifetime,
            keys,
            seeing: Vec::new(),
            ephemeral,
            punches: Vec::new(),
        })
    }

    /// The segment taking writes.
    pub fn open_segment(&self) -> SegmentId {
        self.open
    }

    /// Whether the open segment takes `len` bytes more and holds no more than `limit`
    /// (`Options::segment_limit`).
    pub fn fits(&self, len: u64, limit: u64) -> bool {
        self.tracked[&self.open].len + len <= limit
    }

    /// Changes segment `number` as `change` says, keeping count of whether it is empty.
    fn change<T>(&mut self, number: SegmentId, change: impl FnOnce(&mut Segment<F>) -> T) -> T {
        let changed = change(self.tracked.get_mut(&number).unwrap());
        self.note(number);
        changed
    }

    /// Notes whether segment `number`, tracked, is empty ([`Segment::is_empty`]), as it changed.
    fn note(&mut self, number: SegmentId) {
        if self.tracked[&number].is_empty() {
            self.empty.insert(number);
        } else {
            self.empty.remove(&number);
        }
    }

    /// Reserves `len` bytes of the open segment for a write: the segment, its raw file, and where
    /// in it the write goes. The write is in progress until it is done: held ([`Segments::held`]),
    /// or dropped ([`Segments::dropped`]). cladefs: refused, nothing reserved, unless they are
    /// whole sectors ([`Unsectored`], TASK-411.8).
    pub fn reserve(&mut self, len: u64) -> Result<(SegmentId, Arc<RawFile<F>>, u64), Unsectored> {
        let open = self.open;
        Unsectored::check(self.tracked[&open].len, len)?;
        if len > 0 {
            self.last_written = Some(Instant::now());
        }
        Ok(self.change(open, |segment| {
            let Phase::Open { raw: file, .. } = &segment.phase else {
                unreachable!("the open segment is open")
            };
            let (file, at) = (file.clone(), segment.len);
            segment.len += len;
            segment.size += len;
            segment.writers += 1;
            segment.pending += len;
            (open, file, at)
        }))
    }

    /// A write of `len` bytes at `at` in segment `number` is done, and the segment holds what it
    /// wrote, extents' data: returns whether none is in progress in it any more.
    pub fn held(&mut self, number: SegmentId, (at, len): (u64, u64)) -> bool {
        self.written |= number == self.open;
        self.ended(number, (at, len), len)
    }

    /// A write of `len` bytes at `at` in segment `number` is done, and holds nothing: abandoned, or
    /// to an extent freed since it began; what it wrote is dead space. Returns whether none is in
    /// progress in the segment any more.
    pub fn dropped(&mut self, number: SegmentId, (at, len): (u64, u64)) -> bool {
        self.ended(number, (at, len), 0)
    }

    /// A write of `len` bytes at `at` in segment `number` is done, `live` of them extents' data.
    fn ended(&mut self, number: SegmentId, (at, len): (u64, u64), live: u64) -> bool {
        let mut seeing = Vec::new();
        let idle = self.change(number, |segment| segment.done((at, len), live, &mut seeing));
        self.seeing.extend(seeing.into_iter().map(|part| (number, part)));
        idle
    }

    /// The data of `piece` is in its segment no more: freed, or moved. cladefs: of an acknowledged
    /// ephemeral segment, nothing reads it any more, and it is given back
    /// ([`Segments::take_punches`], TASK-698.2, board 6905).
    pub fn let_go(&mut self, piece: &Piece) {
        let punch = self.ephemeral;
        let acked = self.change(piece.segment, |segment| {
            segment.live -= piece.len;
            punch && segment.acknowledged.is_some()
        });
        if acked {
            self.punches.push((piece.segment, piece.offset, piece.len));
        }
    }

    /// cladefs: the runs of kept segments let go of since this was last asked, to give back
    /// (doc-25, TASK-698.2).
    pub fn take_punches(&mut self) -> Vec<(SegmentId, u64, u64)> {
        std::mem::take(&mut self.punches)
    }

    /// Re-queues punch runs that were deferred because an in-flight read pinned their segment
    /// (board 15828, review 460 #2930) or failed to punch/sync, so the next flush or checkpoint
    /// retries them.
    pub fn requeue_punches(&mut self, punches: impl IntoIterator<Item = (SegmentId, u64, u64)>) {
        self.punches
            .extend(punches.into_iter().filter(|(seg, _, _)| self.tracked.contains_key(seg)));
    }

    /// Appends `len` bytes of an extent's data, sealed in one run, to the open segment, which
    /// holds them: returns its raw file, and where in it they go. cladefs: written once its caller
    /// says so ([`Segments::appended`]); refused, nothing appended, unless they are whole sectors
    /// ([`Unsectored`], TASK-411.8).
    pub fn append(&mut self, len: u64) -> Result<(Arc<RawFile<F>>, u64), Unsectored> {
        Unsectored::check(self.tracked[&self.open].len, len)?;
        self.written = true;
        if len > 0 {
            self.last_written = Some(Instant::now());
        }
        Ok(self.change(self.open, |segment| {
            let Phase::Open { raw: file, .. } = &segment.phase else {
                unreachable!("the open segment is open")
            };
            let (file, at) = (file.clone(), segment.len);
            segment.len += len;
            segment.size += len;
            segment.live += len;
            (file, at)
        }))
    }

    /// cladefs: the `len` bytes appended at `at` to segment `number` ([`Segments::append`]) are
    /// written: the parts this made whole wait for a look ahead (TASK-400).
    pub fn appended(&mut self, number: SegmentId, at: u64, len: u64) {
        let mut seeing = Vec::new();
        self.tracked.get_mut(&number).unwrap().ended(at, len, &mut seeing);
        self.seeing.extend(seeing.into_iter().map(|part| (number, part)));
    }

    /// cladefs: what of segment `number`'s raw file to write back, a write to which, while it is
    /// open, ended at `end` in it (TASK-221): what was written since the writing back last began,
    /// to begin writing back, if [`WRITE_BEHIND`] bytes or more; and what was begun more than
    /// [`WRITTEN_BEHIND_MOST`] bytes before `end`, to wait for. Writes end out of order: what one
    /// of those before it hasn't written yet, the sync of the flush after writes.
    pub fn write_behind(&mut self, number: SegmentId, end: u64) -> Option<Behind<F>> {
        let segment = self.tracked.get_mut(&number)?;
        let Phase::Open { raw, .. } = &segment.phase else { return None };
        let from = segment.written_behind;
        if end < from + WRITE_BEHIND {
            return None;
        }
        segment.written_behind = end;
        let back = segment.written_back;
        let wait = end.checked_sub(WRITTEN_BEHIND_MOST).filter(|&to| to > back).map(|to| {
            segment.written_back = to;
            (back, to - back)
        });
        Some(Behind { raw: raw.file().clone(), begin: (from, end - from), wait })
    }

    /// cladefs: the parts of segments written whole since this was last asked, to look at ahead of
    /// their framings, which read them no more if they frame them in place ([`Segments::see`],
    /// TASK-400).
    pub fn take_seeing(&mut self) -> Vec<(SegmentId, u64)> {
        std::mem::take(&mut self.seeing)
    }

    /// cladefs: segment `number`'s raw file, to look at a part of ahead of its framing, if its
    /// framing is yet to take its parts' looks (TASK-400); the look at its parts seen so far,
    /// which says whether to pack the next ahead too ([`framing::see`]); and whether the cell is
    /// ephemeral, whose look-ahead is raw-only ([`framing::see_raw`], board 11365).
    pub fn see(&self, number: SegmentId) -> Option<(Arc<RawFile<F>>, Look, bool)> {
        let segment = self.tracked.get(&number)?;
        let look = segment.ahead.as_ref()?.look;
        match &segment.phase {
            Phase::Open { raw, .. }
            | Phase::Full { raw: Some(raw), .. }
            | Phase::Framing { raw: Some(raw), .. } => Some((raw.clone(), look, self.ephemeral)),
            Phase::Full { raw: None, .. }
            | Phase::Framing { raw: None, .. }
            | Phase::Failed { .. }
            | Phase::Closed => None,
        }
    }

    /// cladefs: a look ahead at part `part` of segment `number` saw `seen`, and packed it, `held`,
    /// if it did: for its framing, which takes them ([`Segments::take_seen`]), if it is yet to.
    pub fn saw(&mut self, number: SegmentId, part: u64, seen: Seen, held: Option<Hold>) {
        let ahead = self.tracked.get_mut(&number).and_then(|segment| segment.ahead.as_mut());
        if let Some(ahead) = ahead {
            ahead.saw(part, seen, held);
        }
    }

    /// cladefs: what the looks ahead at segment `number`'s parts took, by part, which its framing
    /// takes as it begins: none are taken after (TASK-400).
    pub fn take_seen(&mut self, number: SegmentId) -> Vec<Option<Looked>> {
        let segment = self.tracked.get_mut(&number);
        segment.and_then(|segment| segment.ahead.take()).map_or_else(Vec::new, |ahead| ahead.looked)
    }

    /// cladefs: segment `number`, closed, is acknowledged in the bucket, its object there at `key`
    /// if its framed file is that object (TASK-165.8): the extents sealed in it, which it returns,
    /// are read there from now on, and it leaves the cell once no extent's data is in it here,
    /// the next reaping letting it go as such ([`Reaped`]).
    pub fn acknowledge(&mut self, number: SegmentId, key: Option<&str>) -> Vec<ExtentId> {
        if !self.tracked.contains_key(&number) {
            return Vec::new();
        }
        self.change(number, |segment| {
            segment.acknowledged = Some(key.map(str::to_owned));
            segment.sealed.iter().copied().collect()
        })
    }

    /// cladefs: `extent`, sealed, holds `data` from now on: in the segments, if in any, which say
    /// so once acknowledged in the bucket (TASK-165.8).
    pub fn place(&mut self, extent: ExtentId, data: &Data) {
        self.seat(extent, data, true);
    }

    /// cladefs: `extent`, sealed, holds `data` no more: it was freed, or moved.
    pub fn displace(&mut self, extent: ExtentId, data: &Data) {
        self.seat(extent, data, false);
    }

    /// Notes that `extent`, sealed, is in the segments `data` names, if `seated`, or not.
    fn seat(&mut self, extent: ExtentId, data: &Data, seated: bool) {
        let Data::Pieces(pieces) = data else { return };
        for piece in pieces {
            let sealed = &mut self.tracked.get_mut(&piece.segment).unwrap().sealed;
            if seated {
                sealed.insert(extent);
            } else {
                sealed.remove(&extent);
            }
        }
    }

    /// cladefs: the writes in progress to the segment a closing between commits closes: the first
    /// filled since the last commit, if any, else the open one (`LocalCell::close_now`).
    pub fn closing_writers(&self) -> u64 {
        self.tracked[self.full.first().unwrap_or(&self.open)].writers
    }

    /// cladefs: whether a segment filled since the last commit waits for the next
    /// ([`Phase::Full`]).
    pub fn has_full(&self) -> bool {
        !self.full.is_empty()
    }

    /// cladefs: whether a write is in progress in a segment filled since the last commit, which the
    /// next commit closes ([`Segments::close_full`]): a commit that doesn't wait for the writes in
    /// progress would frame it without that write's bytes (board 14725).
    pub fn full_written_to(&self) -> bool {
        self.full.iter().any(|number| self.tracked[number].writers > 0)
    }

    /// cladefs: whether the guest is filling the segment a closing between commits would close
    /// (TASK-92.41, hotbed question 534): one filled since the last commit, the open one past
    /// [`FILLING`] written since the last commit, or the open one past [`FILLING_BURST`] total
    /// bytes with writes arriving within [`FILLING_ACTIVE`] across frequent commits. Its next
    /// commit seals in place what is one run in it; closed first, the commit copies out all of it,
    /// up to a segment and an extent, and closing mid-burst slices commit-heavy streams into tiny
    /// segments.
    pub fn filling(&self) -> bool {
        let open_len = self.tracked[&self.open].len;
        let written = open_len.saturating_sub(self.committed_len);
        let active_burst = open_len >= FILLING_BURST
            && self.last_written.is_some_and(|at| at.elapsed() < FILLING_ACTIVE);
        self.has_full() || written >= FILLING || active_burst
    }

    /// Has the next commit close the open segment, whatever it holds.
    pub fn want_close(&mut self) {
        self.close_wanted = true;
    }

    /// cladefs: has the next commit cut the version `cut` at its end, which its contents name, and
    /// close the open segment, whose footer names the version (doc-18, TASK-476).
    pub fn close_for_version(&mut self, cut: NewVersion) {
        self.close_wanted = true;
        self.cutting.push(cut);
    }

    /// Whether the open segment holds commits up to `epoch`, the last, which closing it records.
    /// cladefs: or the first full one, which holds those made before it filled, the open segment
    /// none since (TASK-92.41).
    pub fn has_commits(&self, epoch: u64) -> bool {
        match self.full.first() {
            Some(&first) => self.full_window(first).first <= epoch,
            None => self.window.first <= epoch,
        }
    }

    /// cladefs: what the commits made in segment `number`, full, folded ([`Phase::Full`]).
    fn full_window(&self, number: SegmentId) -> &Window {
        match &self.tracked[&number].phase {
            Phase::Full { window, .. } => window,
            _ => unreachable!("{number:?}, filled since the last commit, is full"),
        }
    }

    /// cladefs: whether a commit seals an extent in one run of segment `number` where it is: in the
    /// open segment, or in one filled since the last commit (TASK-92.41).
    pub fn seals_in(&self, number: SegmentId) -> bool {
        number == self.open || self.full.contains(&number)
    }

    /// cladefs: what a flush needs to obtain `number`'s log off the cell's state lock: its already
    /// created log, a reopen handle when closed to bound FDs, or its salt, encryption and an
    /// optional spare to create it from (board 11709, board 12887).
    pub fn take_log_init(&mut self, number: SegmentId) -> LogInit<F> {
        let Some(slot) = self.tracked.get(&number).and_then(|segment| segment.log.as_ref()) else {
            return LogInit::Missing;
        };
        match &slot.state {
            LogState::Open(file) => LogInit::Existing(Log {
                file: Arc::clone(file),
                salt: slot.salt,
                encryption: Arc::clone(&slot.encryption),
            }),
            LogState::Closed => {
                LogInit::Reopen { salt: slot.salt, encryption: Arc::clone(&slot.encryption) }
            }
            LogState::Uncreated => {
                let salt = slot.salt;
                let encryption = Arc::clone(&slot.encryption);
                let spare = self.spares.pop();
                LogInit::Create { salt, encryption, spare }
            }
        }
    }

    /// cladefs: installs the lazily-created log `file` for `number`, whose `logs/` directory entry
    /// is synced by the creating flush before [`Segments::log_entries_synced`] marks it durable.
    /// Keeps the open handle only while `number` is still [`Phase::Open`] (board 12887).
    pub fn install_log(&mut self, number: SegmentId, file: Arc<F>) {
        if let Some(segment) = self.tracked.get_mut(&number)
            && let Some(slot) = segment.log.as_mut()
        {
            slot.state = if matches!(segment.phase, Phase::Open { .. }) {
                LogState::Open(file)
            } else {
                LogState::Closed
            };
            slot.entry_synced = false;
        }
    }

    /// cladefs: marks the `logs/` directory entries of `segments` durable after `sync_dir(LOGS)`
    /// and `dir.barrier()` completed (board 11709).
    pub fn log_entries_synced(&mut self, segments: &[SegmentId]) {
        for number in segments {
            if let Some(slot) =
                self.tracked.get_mut(number).and_then(|segment| segment.log.as_mut())
            {
                slot.entry_synced = true;
            }
        }
    }

    /// cladefs: whether `number` has a log file whose `logs/` directory entry is already durable
    /// on disk (`wal::recover` requires durable logs on both sides of a multi-segment framing batch
    /// to avoid skipping a lost earlier framed segment; board 11709).
    pub fn has_durable_log(&self, number: SegmentId) -> bool {
        self.tracked
            .get(&number)
            .and_then(|segment| segment.log.as_ref())
            .is_some_and(|slot| !matches!(slot.state, LogState::Uncreated) && slot.entry_synced)
    }

    /// cladefs: the log of segment `number`'s commits, open or closed since, which a flush appends
    /// their records to: there until its raw file goes, once it is framed and they are durable
    /// ([`Segments::raw`]).
    pub fn log_file<D: Dir<File = F>>(&self, dir: &D, number: SegmentId) -> Result<Log<F>, Error> {
        if let Some(slot) = self.tracked.get(&number).and_then(|segment| segment.log.as_ref()) {
            match &slot.state {
                LogState::Open(file) => {
                    return Ok(Log {
                        file: Arc::clone(file),
                        salt: slot.salt,
                        encryption: Arc::clone(&slot.encryption),
                    });
                }
                LogState::Closed => {
                    let file = dir.open(&log_path(number), false)?;
                    return Ok(Log {
                        file: Arc::new(file),
                        salt: slot.salt,
                        encryption: Arc::clone(&slot.encryption),
                    });
                }
                LogState::Uncreated => {}
            }
        }
        let file = dir.open(&log_path(number), false)?;
        let mut header = [0; crate::wal::LOG_HEADER];
        file.read_at(&mut header, 0)?;
        let header = LogHeader::of(&header, number)
            .ok_or_else(|| anyhow!("{number:?}'s log has no header of its own"))?;
        let encryption = header.encryption(number, &self.keys)?;
        Ok(Log { file: Arc::new(file), salt: header.salt, encryption })
    }

    /// cladefs: segment `number`'s raw file, as stored, whose data a commit's record checks
    /// (`wal::LogRecord`): there until it goes, once the segment is framed and its commits durable.
    /// cladefs: encrypted, as its records hold its runs (TASK-411.5).
    pub fn raw_file<D: Dir<File = F>>(&self, dir: &D, number: SegmentId) -> Result<Arc<F>, Error> {
        match self.tracked.get(&number).map(|segment| &segment.phase) {
            Some(
                Phase::Open { raw, .. }
                | Phase::Full { raw: Some(raw), .. }
                | Phase::Framing { raw: Some(raw), .. }
                | Phase::Failed { raw: Some(raw), .. },
            ) => Ok(raw.file().clone()),
            _ => {
                if let Some(raw) = self.raw_open.get(&number) {
                    return Ok(raw.file().clone());
                }
                Ok(Arc::new(dir.open(&open_segment_path(number), false)?))
            }
        }
    }

    /// cladefs: the bytes of segment `number`'s data.
    pub fn len(&self, number: SegmentId) -> u64 {
        self.tracked.get(&number).map_or(0, |segment| segment.len)
    }

    /// cladefs: the next bucket segment number this cell's chain will stamp on its open segment
    /// when it closes, used by fast WAL large-extent pre-upload (doc-29).
    pub fn next_bucket_segment(&self) -> u64 {
        self.chain.next_segment()
    }

    /// cladefs: the bytes of the extents the open segment's commits sealed, in its data and in
    /// files of their own: what of the write-ahead log it holds, which closing it uploads, and not
    /// the writes no commit sealed yet, which no upload takes (TASK-165.9); and the first full
    /// one's (TASK-92.41).
    pub fn open_bytes(&self) -> u64 {
        self.window.sealed_bytes
            + self.full.first().map_or(0, |&first| self.full_window(first).sealed_bytes)
    }

    /// Upper bound on bytes that closing every full segment plus the open segment can add to
    /// `state.wal.bytes()`, accounting for raw segment length (including abandoned/freed bytes)
    /// and any own-extent bytes sealed into those segments (review 1036 #5667).
    pub fn max_close_wal_bytes(&self) -> u64 {
        let seg_bound = |id: SegmentId, window: &Window| -> u64 {
            let raw_len = self.len(id);
            raw_len.saturating_add(window.own_bytes)
        };
        let mut total = seg_bound(self.open, &self.window);
        for &id in &self.full {
            total = total.saturating_add(seg_bound(id, self.full_window(id)));
        }
        total.max(self.open_bytes())
    }

    /// Upper bound on bytes that commits folded into the currently open and full (not yet
    /// enqueued) segments can add to an ephemeral cell's next `local-checkpoint` rewrite
    /// (board 14993, review 484 #3060).
    pub fn pending_checkpoint_growth(&self) -> u64 {
        self.full_checkpoint_growth.saturating_add(window_checkpoint_growth(&self.window))
    }

    /// Records commit `epoch`, which changed `changes`, and set its root and the cell's
    /// capacity, if it set them, `extents` the cell's extents as of it, its extents sealed in
    /// the open segment or in files of their own, `next_sequence` the cell's next sequence
    /// number: its contents, as the chain tags it, fold into the open segment's footer to be
    /// ([`Window`]), with the forks it makes ([`Segments::close_for_fork`]). cladefs: and those it
    /// sealed in one run of a segment filled since the last commit, the runs it goes on with, into
    /// that one's, its continuation ([`Continued`], TASK-92.41). Returns the record of each, by its
    /// segment, in the order of the segments, the open one's last: what each segment's log holds
    /// of the commit.
    pub fn record(
        &mut self,
        epoch: u64,
        changes: &[Change],
        (root, capacity): (Option<&[u8]>, Option<u64>),
        extents: &Extents,
        next_sequence: u64,
    ) -> Result<Vec<(SegmentId, Contents)>, Error> {
        let commit = self.chain.tag(epoch);
        let (mut contents, mut runs) = commit_contents((self.open, &self.full), changes, extents)?;
        let mut records = Vec::with_capacity(self.full.len() + 1);
        for &number in &self.full {
            let extents = runs.remove(&number).unwrap_or_default();
            let record =
                Contents { continued: Some(Continued { commit, extents }), ..Contents::default() };
            let Phase::Full { window, .. } = &mut self.tracked.get_mut(&number).unwrap().phase
            else {
                unreachable!("{number:?}, filled since the last commit, is full")
            };
            let before = window_checkpoint_growth(window);
            window.fold(&record);
            let after = window_checkpoint_growth(window);
            self.full_checkpoint_growth =
                self.full_checkpoint_growth.saturating_sub(before).saturating_add(after);
            records.push((number, record));
        }
        contents.commits = vec![commit];
        contents.root = root.map(<[u8]>::to_vec);
        contents.capacity = capacity;
        contents.next_sequence = next_sequence;
        contents.versions = std::mem::take(&mut self.cutting);
        self.window.fold(&contents);
        self.committed_len = self.tracked[&self.open].len;
        records.push((self.open, contents));
        Ok(records)
    }

    /// cladefs: records commit `epoch`, a relocation's, which moved `changes`, `moved` bytes of
    /// extents into the open segment, and changed nothing else ([`Segments::record`], doc-27):
    /// none filled since the last commit, its runs all in the open segment. What the guest wrote
    /// in it since its last commit, which no commit sealed, it leaves as written since: the next
    /// commit seals it in place, and the guest is filling it as before ([`Segments::filling`]).
    pub fn record_moves(
        &mut self,
        epoch: u64,
        changes: &[Change],
        extents: &Extents,
        next_sequence: u64,
        moved: u64,
    ) -> Result<Vec<(SegmentId, Contents)>, Error> {
        ensure!(self.full.is_empty(), "a relocation's commit after a segment filled");
        let commit = self.chain.tag(epoch);
        let (mut contents, runs) = commit_contents((self.open, &self.full), changes, extents)?;
        ensure!(runs.is_empty(), "a relocation's commit going on with a segment filled");
        contents.commits = vec![commit];
        contents.next_sequence = next_sequence;
        self.window.fold(&contents);
        self.committed_len += moved;
        Ok(vec![(self.open, contents)])
    }

    /// cladefs: records commit `epoch`, a version's, which changes nothing but cuts the versions
    /// asked for ([`Segments::close_for_version`]) at its end ([`Segments::record`], boards 14745,
    /// 14746): none filled since the last commit. What the guest wrote in the open segment since
    /// its last commit it leaves as written since, as a relocation's commit does
    /// ([`Segments::record_moves`]).
    pub fn record_cut(
        &mut self,
        epoch: u64,
        capacity: Option<u64>,
        extents: &Extents,
        next_sequence: u64,
    ) -> Result<Vec<(SegmentId, Contents)>, Error> {
        ensure!(self.full.is_empty(), "a version's commit after a segment filled");
        let commit = self.chain.tag(epoch);
        let (mut contents, runs) = commit_contents((self.open, &self.full), &[], extents)?;
        ensure!(runs.is_empty(), "a version's commit going on with a segment filled");
        contents.commits = vec![commit];
        contents.capacity = capacity;
        contents.next_sequence = next_sequence;
        contents.versions = std::mem::take(&mut self.cutting);
        self.window.fold(&contents);
        Ok(vec![(self.open, contents)])
    }

    /// Whether the open segment is to close, as `options` say, once no write is in progress in
    /// it: full, old, wanted closed, or at a fork.
    pub fn due(&self, options: &Options) -> bool {
        let open = &self.tracked[&self.open];
        let old = open.len > 0 && self.opened.elapsed() >= options.segment_age;
        // cladefs: or, in a simulation, at any commit, closing segments of any size (doc-24).
        let early = open.len > 0 && bucket_cell::buggify!(0.1);
        open.writers == 0 && (open.len >= options.segment_size || old || self.close_wanted || early)
    }

    /// Prepares the next open segment's raw file and encryption without mutating `self`, so a
    /// caller that must close atomically (such as a version cut) can reserve it before recording
    /// commits (board 15015, review 245).
    pub fn prepare_next<D: Dir<File = F>>(&self, dir: &D) -> Result<PreparedOpen<F>, Error> {
        let number = self.open;
        debug_assert!(self.full.is_empty(), "{number:?} closes before those filled before it");
        let next = SegmentId { number: number.number + 1, ..number };
        let salt = new_salt(self.lifetime, next);
        let (dek, key) = self.keys.try_encrypting()?;
        let (phase, encryption) = create_open(dir, next, (&dek, key))?;
        Ok(PreparedOpen { next, salt, phase, encryption })
    }

    /// Infallibly closes the open segment using a successor already prepared by
    /// [`Segments::prepare_next`].
    pub fn close_with_prepared(
        &mut self,
        prepared: PreparedOpen<F>,
        epoch: u64,
        next_sequence: u64,
    ) -> Unframed<F> {
        let number = self.open;
        debug_assert!(self.full.is_empty(), "{number:?} closes before those filled before it");
        let PreparedOpen { next, salt, phase, encryption } = prepared;
        debug_assert_eq!(next, SegmentId { number: number.number + 1, ..number });
        let window = std::mem::replace(&mut self.window, Window::starting(number.cell, epoch + 1));
        // What was written to it since the last commit, the next flush syncs, before it appends
        // the records of the commits in it to its log (TASK-165.9): little, written back as it
        // was written (`write_behind`), where the sync wrote it all at once beside the framing,
        // which writes it too, up to 0.8 s under pgbench (GCE r737); and waiting for the framing
        // instead waited for a whole segment's writing, up to 0.55 s (r955, TASK-221).
        let written = std::mem::take(&mut self.written);
        let last = Some(epoch);
        let unframed = self.seal_off(number, (window, last), epoch, next_sequence, written);
        self.tracked.insert(next, Segment::new_in(phase, self.ephemeral, salt, encryption));
        self.unsynced_entries.insert(next);
        self.open = next;
        self.committed_len = 0;
        self.opened = Instant::now();
        self.last_written = None;
        self.close_wanted = false;
        unframed
    }

    /// Closes the open segment, after commit `epoch`, the cell's next sequence number
    /// `next_sequence`: its footer, of what the commits since it opened changed, stamped by the
    /// chain, after its data, to be framed in a file of its own, as object storage keeps segments;
    /// and opens the next, in `dir`. Nothing changes if it fails.
    pub fn close<D: Dir<File = F>>(
        &mut self,
        dir: &D,
        epoch: u64,
        next_sequence: u64,
    ) -> Result<Unframed<F>, Error> {
        let prepared = self.prepare_next(dir)?;
        Ok(self.close_with_prepared(prepared, epoch, next_sequence))
    }

    /// cladefs: closes the first segment filled since the last commit, holding commits, after
    /// commit `epoch`, the last, between commits, as [`Segments::close`] closes the open one: for
    /// an uploader to take the commits in it without waiting for the next (`LocalCell::close_now`).
    /// What was written to it since, the next commit copies out (TASK-92.41).
    pub fn close_first_full(&mut self, epoch: u64, next_sequence: u64) -> Unframed<F> {
        let number = self.full.remove(0);
        let window = self.take_full(number);
        self.full_checkpoint_growth =
            self.full_checkpoint_growth.saturating_sub(window_checkpoint_growth(&window));
        if self.full.is_empty() {
            self.full_checkpoint_growth = 0;
        }
        let last = window.last;
        self.seal_off(number, (window, last), epoch, next_sequence, true)
    }

    /// cladefs: closes the segments filled since the last commit, commit `epoch`, which sealed in
    /// them what was one run in each ([`Segments::record`]), in the order they filled: their
    /// footers name the runs the commit goes on with past them, which the open segment ends, after
    /// what the commits before made in them (TASK-92.41).
    pub fn close_full(&mut self, epoch: u64, next_sequence: u64) -> Vec<Unframed<F>> {
        let full = std::mem::take(&mut self.full);
        self.full_checkpoint_growth = 0;
        if !full.is_empty() {
            SPANNING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let windows: Vec<_> = full.iter().map(|&number| (number, self.take_full(number))).collect();
        (windows.into_iter())
            .map(|(number, window)| {
                let last = window.last;
                self.seal_off(number, (window, last), epoch, next_sequence, true)
            })
            .collect()
    }

    /// cladefs: what the commits made in segment `number`, full, folded, which it holds no more,
    /// closing.
    fn take_full(&mut self, number: SegmentId) -> Window {
        let phase = &mut self.tracked.get_mut(&number).unwrap().phase;
        match phase {
            Phase::Full { window, .. } => std::mem::take(window),
            _ => unreachable!("{number:?}, filled since the last commit, is full"),
        }
    }

    /// cladefs: segment `number`, open or full, closes after commit `epoch`, the last whose data is
    /// in it ([`Phase::Framing`]): its footer, of what `window` folds, naming `last`, its last
    /// commit, if any, stamped by the chain, the cell's next sequence number `next_sequence`; its
    /// raw file synced by the next flush, if `written` since the last commit. Its data, unless no
    /// extent's is in it, nor write in progress, which is framed then as none, its footer alone: a
    /// segment filled whose extents a commit copied out, or freed.
    fn seal_off(
        &mut self,
        number: SegmentId,
        (window, last): (Window, Option<u64>),
        epoch: u64,
        next_sequence: u64,
        written: bool,
    ) -> Unframed<F> {
        let commits = last.map(|last| vec![self.chain.tag(last)]).unwrap_or_default();
        let footer = self.chain.close(window.contents(commits, next_sequence));
        let segment = self.tracked.get_mut(&number).unwrap();
        let (raw, encryption) = match &segment.phase {
            Phase::Open { raw, .. } => (Some(raw.clone()), raw.encryption().clone()),
            Phase::Full { raw, encryption, .. } => {
                self.full_open.remove(&number);
                (raw.clone(), encryption.clone())
            }
            _ => unreachable!("{number:?}, closing, is open or full"),
        };
        if let Some(slot) = segment.log.as_mut() {
            slot.drop_handle();
        }
        let weak_file = raw.as_ref().map(|r| Arc::downgrade(r.file())).unwrap_or_default();
        segment.phase = Phase::Framing {
            raw: raw.clone(),
            encryption: encryption.clone(),
            last: epoch,
            written: None,
        };
        debug_assert!(
            segment.live > 0 || footer.contents.runs().next().is_none(),
            "{number:?} names runs, holding none"
        );
        let len = if segment.live > 0 || segment.writers > 0 { segment.len } else { 0 };
        // Written to in place, its framing would change what the frame says of it.
        let quiet = segment.writers == 0;
        if written {
            self.closed_unsynced.push((open_segment_path(number), weak_file));
        }
        self.closed_since = true;
        Unframed {
            number,
            raw,
            encryption,
            len,
            footer,
            quiet,
            keys: self.keys.clone(),
            ephemeral: self.ephemeral,
        }
    }

    /// cladefs: the open segment, full, takes no more writes, which go to the next, opened in `dir`
    /// after commit `epoch`, the last: it waits for the next commit, which seals what is one run in
    /// it there, and closes it ([`Phase::Full`], TASK-92.41). Writes in progress in it go on, and
    /// reads read it from its raw file. A guest writing more than a segment between commits had
    /// each segment it filled set aside, holding no commit, or closed, holding some, and the commit
    /// copy out of them every extent written since, each into a file of its own past the open
    /// segment's room: what it wrote written twice, its daemon writing some 2.3 times what its
    /// guests did (TASK-79.2, TASK-310). Nothing changes if it fails.
    pub fn fill<D: Dir<File = F>>(&mut self, dir: &D, epoch: u64) -> Result<(), Error> {
        // cladefs: keep at most `FULL_OPEN_LIMIT` full segments' raw handles open between commits
        // so unbounded writes between commits never exhaust `RLIMIT_NOFILE` (board 12887). Run
        // eviction BEFORE `create_open` so retrying after a transient writeback/EMFILE fault frees
        // a descriptor before opening the next segment, scan only `full_open` so eviction stays
        // O(1) on healthy disks (board 15159, review 949 #5461/#5463), and never evict a segment
        // with outstanding write reservations (`writers > 0`) so a writer dropping its clone is
        // never the last handle triggering `Shared::closed()` on ENOSPC (review 952 #5475).
        if self.full_open.len() >= FULL_OPEN_LIMIT {
            let excess = self.full_open.len() + 1 - FULL_OPEN_LIMIT;
            let candidates: Vec<SegmentId> = self
                .full_open
                .iter()
                .copied()
                .filter(|id| self.tracked.get(id).is_none_or(|s| s.writers == 0))
                .take(excess)
                .collect();
            for evict in candidates {
                if let Some(segment) = self.tracked.get_mut(&evict)
                    && let Phase::Full { raw, .. } = &mut segment.phase
                    && let Some(handle) = raw.as_ref()
                {
                    debug_assert_eq!(segment.writers, 0);
                    match handle.file().write_back(0, u64::MAX) {
                        Ok(()) => {
                            *raw = None;
                            self.full_open.remove(&evict);
                        }
                        Err(err) => {
                            log::warn!(
                                "extent store: keeping full segment {evict:?} raw handle open \
                                 after write-back error: {err}"
                            );
                        }
                    }
                } else {
                    self.full_open.remove(&evict);
                }
            }
        }
        let number = self.open;
        let next = SegmentId { number: number.number + 1, ..number };
        let salt = new_salt(self.lifetime, next);
        let (dek, key) = self.keys.try_encrypting()?;
        let (phase, encryption) = create_open(dir, next, (&dek, key))?;
        let window = std::mem::replace(&mut self.window, Window::starting(number.cell, epoch + 1));
        let added_growth = window_checkpoint_growth(&window);
        let segment = self.tracked.get_mut(&number).unwrap();
        let Phase::Open { raw, .. } = &segment.phase else {
            unreachable!("the open segment is open")
        };
        let full_encryption = raw.encryption().clone();
        segment.phase = Phase::Full { raw: Some(raw.clone()), encryption: full_encryption, window };
        if let Some(slot) = segment.log.as_mut() {
            slot.drop_handle();
        }
        self.full.push(number);
        self.full_open.insert(number);
        self.full_checkpoint_growth = self.full_checkpoint_growth.saturating_add(added_growth);
        self.tracked.insert(next, Segment::new_in(phase, self.ephemeral, salt, encryption));
        self.unsynced_entries.insert(next);
        self.open = next;
        self.committed_len = 0;
        self.opened = Instant::now();
        self.last_written = None;
        // What is in it, the commit closing it syncs (`seal_off`); the next's entry with those of
        // segments closed.
        self.written = false;
        self.closed_since = true;
        Ok(())
    }

    /// cladefs: segment `number`, closed and being framed, is in `framed` from now on, durable, its
    /// raw file no more, which goes once the commits its footer names are ([`Segments::raw`]).
    pub fn framed(&mut self, number: SegmentId, framed: Arc<Framed<F>>) {
        let mut closed = 0;
        let mut raw_handle = None;
        self.change(number, |segment| {
            let Phase::Framing { raw, last, .. } =
                std::mem::replace(&mut segment.phase, Phase::Closed)
            else {
                unreachable!("{number:?}, framed, was being framed")
            };
            segment.size = framed.size();
            closed = last;
            raw_handle = raw;
        });
        self.files.insert(number, framed);
        self.raw.push((closed, number));
        if let Some(raw) = raw_handle {
            self.raw_open.insert(number, raw);
        }
        self.framing.remove(&number);
    }

    /// cladefs: segment `number`, being framed, has its framed file `framed` written, whole, being
    /// made durable from now on, which the uploader takes it without waiting for (TASK-384): read
    /// from its raw file still, as its framed file is not yet named its own.
    pub fn written(&mut self, number: SegmentId, framed: Arc<Framed<F>>) {
        let segment = self.tracked.get_mut(&number).expect("a segment being framed is tracked");
        let Phase::Framing { written, .. } = &mut segment.phase else {
            unreachable!("{number:?}, written, was being framed")
        };
        *written = Some(framed);
    }

    /// cladefs: whether segment `number`'s framing is writing its framed file still: the uploader
    /// takes it once it wrote it, not waiting for it to be made durable (TASK-384).
    pub fn is_writing(&self, number: SegmentId) -> bool {
        matches!(
            self.tracked.get(&number),
            Some(Segment { phase: Phase::Framing { written: None, .. }, .. })
        )
    }

    /// cladefs: segment `number`'s framed file, which the uploader uploads: one written, being made
    /// durable (TASK-384), or a closed one's.
    pub fn framed_file<D: Dir<File = F>>(
        &mut self,
        dir: &D,
        number: SegmentId,
    ) -> Result<Arc<Framed<F>>, Error> {
        if let Some(Segment { phase: Phase::Framing { written: Some(framed), .. }, .. }) =
            self.tracked.get(&number)
        {
            return Ok(framed.clone());
        }
        match self.source(dir, number)? {
            Source::Framed(framed) => Ok(framed),
            Source::Raw(..) => bail!("{number:?} is not framed"),
        }
    }

    /// cladefs: segment `number`'s framing failed, for `error`, which failed the cell: it is read
    /// from its raw file, which stays.
    pub fn framing_failed(&mut self, number: SegmentId, error: String) {
        let segment = self.tracked.get_mut(&number).expect("a segment being framed is tracked");
        let Phase::Framing { raw, encryption, .. } =
            std::mem::replace(&mut segment.phase, Phase::Closed)
        else {
            unreachable!("{number:?}, whose framing failed, was being framed")
        };
        segment.phase = Phase::Failed { raw, encryption, error };
        self.framing.remove(&number);
    }

    /// cladefs: segment `number`, closed, is being framed from now on, by a framing that ends
    /// itself ([`Segments::framed`], [`Segments::framing_failed`]).
    pub fn framing_begun(&mut self, number: SegmentId) {
        debug_assert!(self.is_framing(number), "{number:?}, being framed, was closed");
        self.framing.insert(number);
    }

    /// cladefs: those of `framed`, segments being made durable, whose raw files' and logs' entries
    /// no sync has made durable yet, which the making syncs first, before their framed files'
    /// entries ([`make_durable`]): theirs alone, as a segment opened after them, the next's, needs
    /// none of its own durable for theirs (TASK-369); and the flush syncing the directories after a
    /// segment opened marks its entries durable ([`Segments::take_syncs`]), so that each is synced
    /// once, mostly by that flush, long before its segment closes. An opening reads a framed file
    /// whose raw file and log are gone unchecked, whole, and one whose raw file or log is gone as
    /// durable, as those go once it is (`wal::recover`); one whose entries were never durable, a
    /// crash may keep the framed file's entry and lose those, the framed file torn, read as whole,
    /// or following one lost (TASK-310's crash rounds). The flush after a segment closes syncs the
    /// next one's entries, a commit made in it durable then; nothing waits for that flush to frame
    /// a segment. Each framing synced the directory of raw files after its framed file, making the
    /// raw files' entries of the segments opened since durable before the next framing made theirs;
    /// then each synced them first if none had, on a disk VMs share 0.7-3.8 s, the slowest part of
    /// a framing left.
    pub fn unsynced_entries(
        &self,
        framed: impl IntoIterator<Item = SegmentId>,
    ) -> BTreeSet<SegmentId> {
        framed.into_iter().filter(|number| self.unsynced_entries.contains(number)).collect()
    }

    /// cladefs: the entries of `synced`, segments opened, are durable now.
    pub fn entries_synced(&mut self, synced: &BTreeSet<SegmentId>) {
        self.unsynced_entries.retain(|number| !synced.contains(number));
    }

    /// cladefs: where segment `number` stands for a commit sealing the extents in it, for why it
    /// copies them ([`crate::seals`], TASK-92.41).
    pub fn standing(&self, number: SegmentId) -> crate::seals::Standing {
        use crate::seals::Standing;
        match self.tracked.get(&number).map(|segment| &segment.phase) {
            _ if number == self.open => Standing::Open,
            Some(Phase::Full { .. }) => Standing::Full,
            Some(Phase::Framing { .. } | Phase::Failed { .. }) => Standing::Framing,
            Some(Phase::Open { .. } | Phase::Closed) | None => Standing::Closed,
        }
    }

    /// cladefs: whether segment `number` is being framed.
    pub fn is_framing(&self, number: SegmentId) -> bool {
        matches!(self.tracked.get(&number), Some(Segment { phase: Phase::Framing { .. }, .. }))
    }

    /// Whether segment `number` has already been framed and made durable on disk (`Phase::Closed`),
    /// so its commits no longer need their raw segment or per-segment log synced.
    pub fn is_framed_durable(&self, number: SegmentId) -> bool {
        matches!(self.tracked.get(&number), Some(Segment { phase: Phase::Closed, .. }))
    }

    /// cladefs: why segment `number`'s framing failed, if it did.
    pub fn framing_failure(&self, number: SegmentId) -> Option<&str> {
        match self.tracked.get(&number) {
            Some(Segment { phase: Phase::Failed { error, .. }, .. }) => Some(error),
            _ => None,
        }
    }

    /// cladefs: the segments whose framings are running.
    pub fn framings(&self) -> &BTreeSet<SegmentId> {
        &self.framing
    }

    /// cladefs: the paths of the raw files, and logs, of the segments framed whose footers name no
    /// commit past `durable`, the last durable, which may go: an opening reads their framed files
    /// (TASK-153.8, TASK-165.9).
    pub fn raw(&mut self, durable: u64) -> Vec<(SegmentId, Option<Arc<RawFile<F>>>)> {
        let (going, staying) = std::mem::take(&mut self.raw)
            .into_iter()
            .partition::<Vec<_>, _>(|(last, _)| *last <= durable);
        self.raw = staying;
        let mut retired = Vec::with_capacity(going.len());
        for (_, number) in going {
            if let Some(segment) = self.tracked.get_mut(&number) {
                segment.log = None;
            }
            let handle = self.raw_open.remove(&number);
            retired.push((number, handle));
        }
        retired
    }

    /// cladefs: oldest framed-but-unflushed raw handles past [`FULL_OPEN_LIMIT`] to write back
    /// off-lock and release via [`Self::release_raw_handle`], bounding open raw descriptors even
    /// when framing outpaces `flush()` (board 16815, review 947 #5454, review 949 #5463).
    pub fn excess_raw_handles(&self) -> Vec<(SegmentId, Arc<RawFile<F>>)> {
        let excess = self.raw_open.len().saturating_sub(FULL_OPEN_LIMIT);
        if excess == 0 {
            return Vec::new();
        }
        self.raw_open
            .iter()
            .filter(|(number, _)| self.tracked.get(number).is_none_or(|s| s.writers == 0))
            .take(excess)
            .map(|(&number, handle)| (number, Arc::clone(handle)))
            .collect()
    }

    /// cladefs: drops the cached raw handle for framed segment `number` after its dirty pages
    /// were written back cleanly (`Self::excess_raw_handles`, review 947 #5454, review 949 #5463).
    pub fn release_raw_handle(&mut self, number: SegmentId) {
        if self.tracked.get(&number).is_none_or(|s| s.writers == 0) {
            self.raw_open.remove(&number);
        }
    }

    /// cladefs: inline version of raw-handle eviction for the synchronous caller-thread framing
    /// fallback (`make_written_durable_here`, review 947 #5454, review 949 #5463).
    pub fn evict_excess_raw_inline(&mut self) {
        let excess = self.raw_open.len().saturating_sub(FULL_OPEN_LIMIT);
        if excess == 0 {
            return;
        }
        let candidates: Vec<SegmentId> = self
            .raw_open
            .keys()
            .copied()
            .filter(|id| self.tracked.get(id).is_none_or(|s| s.writers == 0))
            .take(excess)
            .collect();
        for number in candidates {
            if let Some(handle) = self.raw_open.get(&number) {
                match handle.file().write_back(0, u64::MAX) {
                    Ok(()) => {
                        self.raw_open.remove(&number);
                    }
                    Err(err) => {
                        log::warn!(
                            "extent store: keeping framed segment {number:?} raw handle open \
                             after write-back error: {err}"
                        );
                    }
                }
            }
        }
    }

    /// cladefs: whether `segment` still has a live log slot: open, full, being framed, failed, or
    /// framed whose raw file and log have not yet retired via [`Segments::raw`].
    pub fn has_log(&self, segment: SegmentId) -> bool {
        self.tracked.get(&segment).is_some_and(|segment| segment.log.is_some())
    }

    /// cladefs: whether the cell keeps another spare log ([`SPARES`]).
    pub fn wants_spare(&self) -> bool {
        self.spares.len() < SPARES
    }

    /// cladefs: the log of `segment`, gone, is a spare now, at [`spare_path`].
    pub fn spare(&mut self, segment: SegmentId) {
        self.spares.push(segment);
    }

    /// The file of segment `number`, opened in `dir` if it isn't: the raw file of the open segment,
    /// or of one filled or being framed; a closed one's framed file (or, for an ephemeral cell, a
    /// sector-by-sector [`Source::Raw`] view over the closed `Encryption::Sectors` file so
    /// punching freed 4 KiB sectors never invalidates 1 MiB part tags; board 6905).
    pub fn source<D: Dir<File = F>>(
        &mut self,
        dir: &D,
        number: SegmentId,
    ) -> Result<Source<F>, Error> {
        let segment = self.tracked.get(&number).ok_or_else(|| anyhow!("no segment {number:?}"))?;
        match &segment.phase {
            Phase::Open { raw, .. }
            | Phase::Full { raw: Some(raw), .. }
            | Phase::Framing { raw: Some(raw), .. }
            | Phase::Failed { raw: Some(raw), .. } => {
                return Ok(Source::Raw(raw.clone()));
            }
            Phase::Full { encryption, .. }
            | Phase::Framing { encryption, .. }
            | Phase::Failed { encryption, .. } => {
                let path = open_segment_path(number);
                let file = dir.open(&path, true).with_context(|| format!("opening {path}"))?;
                return Ok(Source::Raw(Arc::new(RawFile::new(file, encryption.clone()))));
            }
            Phase::Closed => {}
        }
        let framed = match self.files.get(number) {
            Some(framed) => framed,
            None => {
                let path = segment_path(number);
                let keys = self.keys.of(number.cell);
                let framed = Arc::new(Framed::open(
                    dir.open(&path, true)?,
                    &path,
                    &keys,
                    crate::framed::unpacked_for(dir.host()),
                )?);
                self.files.insert(number, framed)
            }
        };
        if self.ephemeral {
            let extent_frame::Encryption::Sectors { key, salt } = framed.parts.frame.encryption
            else {
                bail!("ephemeral segment {number:?} is not sector-encrypted");
            };
            let keys = self.keys.of(number.cell);
            let dek = keys
                .dek(key)
                .ok_or_else(|| anyhow!("no key {key:?} for ephemeral segment {number:?}"))?;
            let encryption = Arc::new(RawEncryption::of(dek, key, salt));
            return Ok(Source::Raw(Arc::new(RawFile::from_arc(framed.file.clone(), encryption))));
        }
        Ok(Source::Framed(framed))
    }

    /// cladefs: the underlying file of closed segment `number`, if it is tracked and closed: what
    /// an ephemeral cell punches freed runs out of (board 6905). Failing if it can't be opened,
    /// never taken for one there is none of (board 6908).
    pub fn closed_file<D: Dir<File = F>>(
        &mut self,
        dir: &D,
        number: SegmentId,
    ) -> Result<Option<Arc<F>>, Error> {
        if !matches!(self.tracked.get(&number).map(|s| &s.phase), Some(Phase::Closed)) {
            return Ok(None);
        }
        if let Some(framed) = self.files.get(number) {
            return Ok(Some(framed.file.clone()));
        }
        let path = segment_path(number);
        let keys = self.keys.of(number.cell);
        let file = dir.open(&path, true).with_context(|| format!("opening {path}"))?;
        let framed =
            Arc::new(Framed::open(file, &path, &keys, crate::framed::unpacked_for(dir.host()))?);
        Ok(Some(self.files.insert(number, framed).file.clone()))
    }

    /// Adds to `syncs` what the next commit's flush syncs of the segments': the open segment's
    /// file, if it was written since the last commit, keeping its pages in the host's page cache,
    /// as they go with it once it is framed and removed (TASK-92.23); and if one closed since, the
    /// directories of open segments and of their logs. cladefs: not that of framed ones, whose
    /// framings make their entries durable (`make_durable`): the commit needs none of them, and
    /// each directory's sync was a journal commit of the host's file system's and a flush of its
    /// disk's cache more for the commits' durability to wait for (TASK-310). Returns the segments
    /// whose entries those directories' syncs make durable, the flush to mark them so once it
    /// synced ([`Segments::entries_synced`]): a making of segments framed durable synced them
    /// again, a journal commit more, before which a disk VMs share kept flushes' syncs waiting
    /// seconds (TASK-369).
    pub fn take_syncs(&mut self, syncs: &mut Syncs<F>) -> BTreeSet<SegmentId> {
        if std::mem::take(&mut self.written) {
            let Phase::Open { raw, .. } = &self.tracked[&self.open].phase else {
                unreachable!("the open segment is open")
            };
            syncs.cached(raw.file().clone());
        }
        for (path, open) in self.closed_unsynced.drain(..) {
            syncs.cached_path(path, open);
        }
        if !std::mem::take(&mut self.closed_since) || self.unsynced_entries.is_empty() {
            return BTreeSet::new();
        }
        syncs.dir(cell_dir(OPEN_SEGMENTS, self.open.cell));
        self.unsynced_entries.clone()
    }

    /// Lets go of the segments no extent's data is in any more, closed and acknowledged in the
    /// bucket (or covered by an ephemeral cell's local checkpoint), which no write is in progress
    /// in, and returns them.
    pub fn reap(&mut self) -> Vec<Reaped> {
        let dead: Vec<SegmentId> = self.empty.iter().copied().collect();
        let mut reaped = Vec::with_capacity(dead.len());
        for number in dead {
            self.empty.remove(&number);
            let segment = self.tracked.remove(&number).unwrap();
            self.files.remove(number);
            let key = segment.acknowledged.expect("a segment reaped is acknowledged");
            reaped.push((number, key));
        }
        reaped
    }

    /// What the segments take: how many there are, the bytes of their data, of extents' data, and
    /// of their files; none of what the extents stored on their own take.
    pub fn usage(&self) -> Usage {
        let all = || self.tracked.values();
        Usage {
            segments: all().count() as u64,
            segment_bytes: all().map(|segment| segment.len).sum(),
            live_bytes: all().map(|segment| segment.live).sum(),
            own_bytes: 0,
            disk_bytes: all().map(|segment| segment.size).sum(),
            kept_bytes: 0,
        }
    }

    /// cladefs: panics unless what it counts of the segments it tracks is what `recount` says they
    /// hold, as the cell holds them; and it tracks every segment the cell holds extents in
    /// (TASK-160.16).
    #[cfg(any(test, feature = "audit"))]
    pub fn audit(&self, recount: &Recount) {
        let none = (Vec::new(), BTreeSet::new());
        for (number, segment) in &self.tracked {
            let (pieces, sealed) = recount.held.get(number).unwrap_or(&none);
            assert_eq!(self.empty.contains(number), segment.is_empty(), "{number:?}, empty");
            segment.audit(*number, pieces, sealed);
        }
        assert!(self.empty.iter().all(|number| self.tracked.contains_key(number)));
        for number in recount.held.keys() {
            assert!(self.tracked.contains_key(number), "{number:?}, held, untracked");
        }
    }
}

/// cladefs: what each segment holds, recounted from what the cell holds, for [`Segments::audit`]
/// (TASK-160.16): the pieces of extents' data in it, of the extents the cell holds, open or
/// sealed, and of those it keeps, freed; and the extents sealed in it.
#[cfg(any(test, feature = "audit"))]
#[derive(Default)]
pub(crate) struct Recount {
    held: BTreeMap<SegmentId, (Vec<Piece>, BTreeSet<ExtentId>)>,
}

#[cfg(any(test, feature = "audit"))]
use crate::layout::Extent;

#[cfg(any(test, feature = "audit"))]
impl Recount {
    /// The cell holds `extent` as `entry` says, sealed if `sealed`, or open.
    pub fn holds(&mut self, extent: ExtentId, entry: &Extent, sealed: bool) {
        let Data::Pieces(pieces) = &entry.data else { return };
        for piece in pieces {
            let (held, seated) = self.held.entry(piece.segment).or_default();
            held.push(*piece);
            if sealed {
                seated.insert(extent);
            }
        }
    }

    /// The cell holds an open `Packing::Own` overlay piece in segments until seal or free
    /// (board 15552).
    pub fn hold_open_piece(&mut self, piece: Piece) {
        self.held.entry(piece.segment).or_default().0.push(piece);
    }

    /// The cell keeps `entry`'s data, freed.
    pub fn keeps(&mut self, entry: &Extent) {
        let Data::Pieces(pieces) = &entry.data else { return };
        for piece in pieces {
            self.held.entry(piece.segment).or_default().0.push(*piece);
        }
    }
}

/// cladefs: a segment just closed, whose data is yet to be framed, with `footer`
/// ([`Unframed::frame`]): off the commit that closed it, on a thread of its own, whose framing
/// ends itself (TASK-153.8).
pub(crate) struct Unframed<F> {
    number: SegmentId,
    raw: Option<Arc<RawFile<F>>>,
    encryption: Arc<RawEncryption>,
    len: u64,
    pub footer: Footer,
    /// cladefs: whether no write was in progress in it as it closed, none to come: what framing it
    /// in place needs, which leaves its data where it is (TASK-310).
    quiet: bool,
    /// cladefs: the cell's keys, whose newest DEK of its cell it is encrypted under, if any
    /// (TASK-411.3).
    keys: Arc<Ring>,
    /// cladefs: whether this segment belongs to an ephemeral cell, which always frames in place
    /// as `Encryption::Sectors` so freed sectors can be punched in place (board 6905).
    ephemeral: bool,
}

impl<F: File> Unframed<F> {
    /// The segment.
    pub fn number(&self) -> SegmentId {
        self.number
    }

    /// cladefs: the bytes of its data, framed.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Frames it in its framed file in `dir`, and returns that, written, not yet durable, under a
    /// name of its own until it is ([`framing_path`]): what [`make_durable`] makes durable, with
    /// its entry, together with others framed meanwhile, syncing nothing itself (TASK-310). Its raw
    /// file may go once it is, and the commits its footer names are too. cladefs: the files of the
    /// extents stored on their own its footer names are durable first, so that a framed file a
    /// crash leaves whole names none torn (TASK-165.9). `ahead`, what looks ahead at its parts
    /// took, by part, as it filled ([`Segments::take_seen`], TASK-400).
    #[cfg(test)]
    pub fn frame<D: Dir<File = F>>(
        &self,
        dir: &D,
        ahead: Vec<Option<Looked>>,
    ) -> Result<Arc<Framed<F>>, Error> {
        self.frame_as(dir, ahead, bucket_cell::layout::FORMAT.current)
    }

    pub fn frame_as<D: Dir<File = F>>(
        &self,
        dir: &D,
        ahead: Vec<Option<Looked>>,
        bucket_format: u32,
    ) -> Result<Arc<Framed<F>>, Error> {
        // cladefs: timed, phase by phase (TASK-165.9), with its waits to run (TASK-336).
        let mut timing = Timing::since(Instant::now());
        // The extents stored on their own it names, durable before it is, as a flush syncs them,
        // several at once: synced by path so a segment naming many large extents never holds
        // unbounded open FDs at once (board 12887).
        let mut own = Syncs::default();
        for extent in self.footer.own_extents() {
            own.own_file(extent_path(extent), std::sync::Weak::new());
            own.dir(cell_dir(EXTENTS, self.number.cell));
        }
        own.sync(dir)?;
        timing.took(framing_phase::OWN);
        let footer = bucket_cell::layout::encode_segment_footer_as(&self.footer, bucket_format);
        let (path, raw_path) = (framing_path(self.number), open_segment_path(self.number));
        let raw_file = match &self.raw {
            Some(raw) => raw.clone(),
            None => Arc::new(RawFile::new(
                dir.open(&raw_path, true).with_context(|| format!("opening {raw_path}"))?,
                self.encryption.clone(),
            )),
        };
        let raw = (raw_path.as_str(), &raw_file);
        let data = (self.len, self.quiet, self.ephemeral, ahead);
        let (dek, key) = self.keys.try_encrypting()?;
        let (framed, how) =
            match frame_segment(dir, &path, raw, data, (&footer, (&dek, key)), &mut timing) {
                Ok(done) => done,
                Err(err) => {
                    // Remove any partial framing file so a retry never hits EEXIST (board 15015).
                    let _ = dir.remove(&path);
                    return Err(err);
                }
            };
        timings::framed(self.number, how, timing.end());
        Ok(framed)
    }
}

/// cladefs: makes `framed`, segments of `cell` framed since the last such call, whose framings
/// wrote them, the oldest written at `since`, durable together: each framed file synced, several
/// at once, then renamed its segment's ([`framing_path`]), and the directory of framed files, their
/// entries, synced once for them all (TASK-310); first, if `entries`, the directories of raw files
/// and logs, for the segments opened since they were last synced ([`Segments::unsynced_entries`]),
/// so that no framed file's entry is durable before its raw file's and log's. Each framing synced
/// its own file, then the directories of framed and of raw files, one after another: three syncs,
/// each a journal commit of the host's file system and a flush of its disk's cache, whose queue a
/// disk VMs share keeps full, 2-4 s each with eight VMs writing at once, the framings after it
/// waiting (TASK-92.41's A/B on the test host). The segments' framings end once it returns: what
/// waits for their framed files to be durable waits for that (the uploader, a closing between
/// commits, a cell's closing), and their raw files and logs go no sooner, as before. A crash
/// meanwhile may keep any of the framed files whole, each torn or not as the others are, under its
/// own name or its segment's: an opening removes the first, and reads one whole only while those
/// before it are whole too, checking each whose raw file is still there, and closes again from its
/// raw file and log any after the first that isn't (`wal::recover`).
pub(crate) fn make_durable<D: Dir>(
    dir: &D,
    cell: u64,
    (framed, entries, logged): (&[(SegmentId, Arc<Framed<D::File>>)], bool, &[bool]),
    since: Instant,
) -> Result<(), Error> {
    debug_assert_eq!(framed.len(), logged.len());
    // Where the segments are framed, written, not yet durable: their framings still running.
    fail::fail_point!("segments::making_durable");
    let mut timing = Timing::since(since);
    timing.took(durable::WAIT);
    if entries {
        let mut opened = Syncs::default();
        opened.dir(cell_dir(OPEN_SEGMENTS, cell));
        opened.sync_dirs(dir)?;
    }
    timing.took(durable::ENTRIES);
    // cladefs: each written back a piece at a time, waiting for each, then synced: so that its
    // sync, and the syncs of the daemon's turns, which the host's journal makes wait for what was
    // begun before them, find little of it to write at once, as a framed segment's 32 MiB synced
    // at once kept them waiting up to a second (GCE r728, TASK-165.9). Its framing waited for
    // each piece itself, 1.0-2.7 s a framing behind a disk VMs share (TASK-401), and the uploader
    // waited for the framing: it reads the framed file through the host's page cache now, which
    // holds what the framing wrote ([`crate::read_object`]).
    let mut syncs = Syncs::default();
    for (_, framed) in framed {
        write_back_by_pieces(&*framed.file)?;
        syncs.file(framed.file.clone());
    }
    syncs.dir(cell_dir(SEGMENTS, cell));
    syncs.sync_files(dir)?;
    // Verify each framed inode's physical size matches its logical framed length before renaming
    // it durable so a retried sync after an unaligned direct-write `set_len` failure can never
    // publish a padded/malformed frame (review 257 #1404).
    for (number, framed) in framed {
        let actual = framed.file.size()?;
        let expected = framed.size();
        if actual != expected {
            return Err(Error::new(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "framed segment {number:?} size mismatch before publish: \
                     actual {actual} != expected {expected}"
                ),
            )));
        }
    }
    timing.took(durable::FILES);
    for (i, &(number, _)) in framed.iter().enumerate() {
        let (from, to) = (framing_path(number), segment_path(number));
        rename_framed(dir, &from, &to)?;
        // cladefs: wal::recover detects a missing earlier framed segment via `raw && own` (a
        // durable log file). When either adjacent segment in a multi-segment batch has no durable
        // log yet (lazy log creation, board 11709), flush `SEGMENTS` between renames so the later
        // framed segment can never survive a crash without the earlier one.
        if i + 1 < framed.len() && (!logged[i] || !logged[i + 1]) {
            syncs.sync_dirs(dir)?;
            dir.barrier()?;
        }
    }
    syncs.sync_dirs(dir)?;
    dir.barrier()?;
    timing.took(durable::DIRS);
    timings::made_durable(cell, framed.len(), timing.end());
    Ok(())
}

/// Renames a framed segment `from` -> `to`, tolerating `ENOENT` when `to` is already in place
/// from an earlier `make_durable` attempt whose `sync_dirs` / `barrier` failed transiently
/// (board 15015, review 245).
fn rename_framed<D: Dir>(dir: &D, from: &str, to: &str) -> Result<(), Error> {
    match dir.rename(from, to) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => match dir.open(to, true) {
            Ok(_) => Ok(()),
            Err(open_err) if open_err.kind() == io::ErrorKind::NotFound => {
                Err(Error::new(err).context(format!("renaming {from} {to}")))
            }
            Err(open_err) => Err(Error::new(open_err).context(format!("checking renamed {to}"))),
        },
        Err(err) => Err(Error::new(err).context(format!("renaming {from} {to}"))),
    }
}

/// cladefs: writes `file`, a framed file, back to the host's disk a piece of [`WRITTEN_BACK`] bytes
/// at a time, waiting for each ([`make_durable`]): what of it is written back already, an in-place
/// framing's raw data, the guest's writes wrote back, it waits for no more.
fn write_back_by_pieces<F: File>(file: &F) -> io::Result<()> {
    let size = file.size()?;
    for at in (0..size).step_by(WRITTEN_BACK as usize) {
        file.write_back(at, (size - at).min(WRITTEN_BACK))?;
    }
    Ok(())
}

/// cladefs: the bytes written to the open segment since the last commit from which the guest is
/// filling it ([`Segments::filling`]): more than the flush of a daemon's turn writes at once
/// ([`WRITTEN_BEHIND_MOST`]), a bulk write's, not a journal's or a database's between its commits.
pub(crate) const FILLING: u64 = 8 << 20;

/// cladefs: total bytes already in the open segment from which active writes across frequent
/// commits count as filling ([`Segments::filling`], hotbed question 534): well above a journal's
/// or database's tiny commits so those still close on the uploader's interval, while keeping
/// commit-heavy bulk writes (e.g. git clones, builds, FUSE provisioning) open to fill a segment.
pub(crate) const FILLING_BURST: u64 = 1 << 20;

/// cladefs: how recently the open segment must have received a write for an active burst
/// ([`FILLING_BURST`]) to hold off an interval close ([`Segments::filling`]).
pub(crate) const FILLING_ACTIVE: Duration = Duration::from_secs(2);

/// cladefs: the bytes of the open segment's raw file whose writing back begins at once, written
/// ([`Segments::write_behind`], TASK-221).
pub(crate) const WRITE_BEHIND: u64 = 1 << 20;

/// cladefs: the most bytes of the open segment's raw file whose writing back began that its writes
/// go on past, not waiting for it ([`Segments::write_behind`]): what the sync of a daemon's turn
/// writes of what its guest wrote, at most, but for the writes in progress then. A guest's burst
/// outran the host's disk, up to 300 MB a second under pgbench against some 200, and its writing
/// back, begun but not waited for, filled the disk's queue as waiting in the host's page cache did:
/// the syncs of the turns after waited behind it, up to 0.6 s (GCE r956, TASK-221). Waiting, its
/// writes go on as fast as the disk takes them.
pub(crate) const WRITTEN_BEHIND_MOST: u64 = 8 << 20;

/// cladefs: what of the open segment's raw file to write back, a write to it done
/// ([`Segments::write_behind`]): a range to begin writing back, and one to wait for, if any.
pub(crate) struct Behind<F> {
    pub raw: Arc<F>,
    pub begin: (u64, u64),
    pub wait: Option<(u64, u64)>,
}

/// cladefs: the bytes of a framed file [`make_durable`] writes back at a time, waiting for each,
/// before it syncs it ([`File::write_back`]): what a sync behind it, a daemon's turn's, waits for
/// at most, as the host's disk writes them.
pub(crate) const WRITTEN_BACK: u64 = 1 << 20;

/// cladefs: what a segment's looks ahead at its parts took as it filled, for its framing, which
/// reads them no more if it frames the segment in place, or holds them packed (TASK-400): of each
/// part, the bytes of it written, each by a write ended or an append, and once all are, what a look
/// at it took, if one did; and the look at all of those seen, which says whether the segment will
/// be framed in place, as its framing's does ([`Look::saves_little`]).
#[derive(Default)]
struct Ahead {
    written: Vec<u64>,
    looked: Vec<Option<Looked>>,
    look: Look,
}

impl Ahead {
    /// The `len` bytes at `at` are written: the parts this made whole, all their bytes written. A
    /// segment's writes write each of its bytes once, its reservations never overlapping, nor its
    /// appends.
    fn ended(&mut self, at: u64, len: u64) -> impl Iterator<Item = u64> + use<> {
        let (end, mut whole) = (at + len, Vec::new());
        for part in at / PART..end.div_ceil(PART) {
            let (from, to) = (at.max(part * PART), end.min((part + 1) * PART));
            let part_at = part as usize;
            if self.written.len() <= part_at {
                self.written.resize(part_at + 1, 0);
            }
            self.written[part_at] += to - from;
            debug_assert!(self.written[part_at] <= PART, "part {part} written twice");
            if self.written[part_at] == PART {
                whole.push(part);
            }
        }
        whole.into_iter()
    }

    /// A look at part `part` saw `seen`, and packed it, `held`, if it did. Once the parts seen
    /// say the segment will be framed in place, it holds none of them packed: its framing reads
    /// them not, nor any part, but for those not seen ahead.
    fn saw(&mut self, part: u64, seen: Seen, held: Option<Hold>) {
        let part = part as usize;
        if self.looked.len() <= part {
            self.looked.resize_with(part + 1, || None);
        }
        self.look = self.look.plus(seen.look);
        let held = match self.look.saves_little() {
            true => {
                self.looked.iter_mut().flatten().for_each(|looked| looked.held = None);
                None
            }
            false => held,
        };
        self.looked[part] = Some(Looked { seen, held });
    }
}

/// cladefs: frames the `len` bytes of a closed segment's data, which its raw file `raw`, at
/// `raw_path`, holds, with `footer`, into the framed file at `path` in `dir`: counted in
/// [`segment_closes`], and timed in `timing`, reading, compressing and writing (TASK-336); and
/// returns how ([`How`]). In place, if `quiet`, no write in progress in it, and compressing its
/// parts saves less than an eighth of its data ([`framing::IN_PLACE_SAVING`]), each stored raw
/// then, as an object of such parts holds them as they are, where they are: its raw file, its tail
/// appended, is its framed file, by another name ([`Dir::link`]), its data written once, as its
/// guest wrote it (TASK-310). A segment's data was written twice, raw, which the host's disk wrote
/// back as the guest wrote it, and framed: as much again as its guest wrote, the disk's other
/// writers waiting behind it, on a disk VMs share. Or else in a file of its own, as before. Its
/// parts looked at `ahead`, as it filled ([`Segments::take_seen`]), it reads only to frame it in a
/// copy, and not those packed then, held still (TASK-400). cladefs: encrypted, if `encrypting`
/// gives a DEK, its cell's newest: in a copy, its parts compressed and encrypted with AES-GCM
/// (TASK-411.3); in place as in the clear, its raw file, encrypted, AES-256-XTS by sector, the
/// object of its sectors as they are, each part tagged ([`extent_frame::Encryption::Sectors`],
/// TASK-411.23). Framed in a copy, an encrypted segment wrote every byte twice, the guests' writes
/// 1.9 times over on fxfs-guest-sandboxes against 1.16 in the clear. Its parts looked at ahead are
/// seen as stored, and held packed in the clear until its framing encrypts them ([`framing`],
/// TASK-421).
fn frame_segment<D: Dir>(
    dir: &D,
    path: &str,
    (raw_path, raw): (&str, &Arc<RawFile<D::File>>),
    (len, quiet, ephemeral, ahead): (u64, bool, bool, Vec<Option<Looked>>),
    (footer, encrypting): (&[u8], bucket_cell::layout::EncryptionKey<'_>),
    timing: &mut Timing<4>,
) -> Result<(Arc<Framed<D::File>>, How), Error> {
    let started = Instant::now();
    // cladefs: in place, whole sectors of its raw file, its object their sectors under the raw
    // file's key (TASK-411.23). Ephemeral segments always frame in place as `Encryption::Sectors`
    // without compression so freed 4 KiB sectors can be punched in place (board 6905).
    let sectors = raw.sectors();
    if ephemeral {
        // Only frame in place when the segment has whole sectors of live data and no in-flight
        // writer (`quiet && len > 0 && len.is_multiple_of(SECTOR)`): an empty-live segment may
        // still have stale bytes in `raw` that `frame_in_place` would not truncate, and an
        // in-flight writer would race with hard-linking `raw` (board 6905).
        let in_place = quiet && len > 0 && len.is_multiple_of(SECTOR);
        if in_place {
            let parts = framing::read_raw(&**raw, len, ahead)?;
            let read: u64 =
                parts.iter().filter(|part| part.data.is_some()).map(|part| part.len).sum();
            FRAMING_READ.fetch_add(read, std::sync::atomic::Ordering::Relaxed);
            timing.took(framing_phase::READ);
            let mut packer = extent_frame::Packer::in_place(sectors.clone());
            let raw_parts = parts.iter().zip(0..).map(|(read, part)| {
                debug_assert_eq!(read.seen.part.len, (len - part * PART).min(PART), "part {part}");
                read.seen.part
            });
            packer.push_raw_parts(raw_parts);
            drop(parts);
            let end = packer.end();
            let (tail, parts) = packer.finish_parts(footer);
            timing.took(framing_phase::COMPRESS);
            if let Some(file) = frame_in_place(dir, (raw_path, raw.file()), path, end, &tail)? {
                timing.took(framing_phase::WRITE);
                SEGMENT_CLOSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let nanos = started.elapsed().as_nanos() as u64;
                SEGMENT_CLOSE_NS.fetch_add(nanos, std::sync::atomic::Ordering::Relaxed);
                return Ok((
                    Arc::new(Framed::new(file, parts, crate::framed::unpacked_for(dir.host()))),
                    How { in_place: true, len, read, held: 0 },
                ));
            }
            // Directory does not support hard-linking: copy exact sector data to a fresh file.
            let file = create_fresh_framing(dir, path)?;
            fail::fail_point!("segments::framing");
            let mut at = 0u64;
            while at < len {
                let take = (len - at).min(PART) as usize;
                let buf = crate::framed::read_aligned(&**raw.file(), at, take)?;
                write_framed(&file, buf.as_slice(), at)?;
                at += take as u64;
            }
            write_framed(&file, &tail, end)?;
            timing.took(framing_phase::WRITE);
            SEGMENT_CLOSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nanos = started.elapsed().as_nanos() as u64;
            SEGMENT_CLOSE_NS.fetch_add(nanos, std::sync::atomic::Ordering::Relaxed);
            return Ok((
                Arc::new(Framed::new(
                    Arc::new(file),
                    parts,
                    crate::framed::unpacked_for(dir.host()),
                )),
                How { in_place: false, len, read, held: 0 },
            ));
        }
        let file = create_fresh_framing(dir, path)?;
        fail::fail_point!("segments::framing");
        let mut packer = extent_frame::Packer::in_place(sectors.clone());
        let mut at = 0u64;
        let mut part = 0u64;
        while at < len {
            let take = (len - at).min(PART) as usize;
            let buf = crate::framed::read_aligned(&**raw.file(), at, take)?;
            packer.push_raw_parts([extent_frame::RawPart::of(part, buf.as_slice(), sectors)]);
            write_framed(&file, buf.as_slice(), at)?;
            at += take as u64;
            part += 1;
        }
        FRAMING_READ.fetch_add(len, std::sync::atomic::Ordering::Relaxed);
        timing.took(framing_phase::READ);
        let end = packer.end();
        let (tail, parts) = packer.finish_parts(footer);
        timing.took(framing_phase::COMPRESS);
        write_framed(&file, &tail, end)?;
        timing.took(framing_phase::WRITE);
        SEGMENT_CLOSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = started.elapsed().as_nanos() as u64;
        SEGMENT_CLOSE_NS.fetch_add(nanos, std::sync::atomic::Ordering::Relaxed);
        return Ok((
            Arc::new(Framed::new(Arc::new(file), parts, crate::framed::unpacked_for(dir.host()))),
            How { in_place: false, len, read: len, held: 0 },
        ));
    }
    // cladefs: its parts read, each in a buffer kept for the framings after; checksummed and looked
    // at if it may be framed in place (TASK-336), but for those seen ahead, and those packed then
    // (TASK-400).
    // cladefs: in a copy, its parts encrypted with AES-GCM (TASK-411.2, TASK-411.3).
    let mut packer = extent_frame::Packer::new(encrypting);
    let in_place_maybe = quiet && len > 0 && len.is_multiple_of(SECTOR);
    let mut parts = framing::read(&**raw, len, in_place_maybe, ahead)?;
    // cladefs: in place at once if a look at its parts says compressing them saves too little,
    // compressing no more of them: compressing every part to tell was most of what framings took
    // with eight VMs framing at once, up to 0.9 s each; else by them all (TASK-310). The parts
    // packed ahead, held, held no more either way.
    let look = parts.iter().fold(Look::default(), |look, part| look.plus(part.seen.look));
    let sampled = in_place_maybe && look.saves_little();
    if !sampled {
        framing::fill(&**raw, len, &mut parts)?;
    }
    let bytes = |of: fn(&framing::Read) -> bool| -> u64 {
        parts.iter().filter(|part| of(part)).map(|part| part.len).sum()
    };
    let (read, held) = (bytes(|part| part.data.is_some()), bytes(|part| part.packed.is_some()));
    FRAMING_READ.fetch_add(read, std::sync::atomic::Ordering::Relaxed);
    timing.took(framing_phase::READ);
    let mut packed = Vec::new();
    if !sampled {
        // On threads of their own, whose waits to run count in this one's stead.
        let handing = timing.waits.handing();
        let waited = framing::pack(&mut parts, packer.key());
        timing.waits.handed(handing, waited);
        for part in &parts {
            let (stored, how) = part.stored();
            packer.push_stored(&mut packed, part.len, stored, how);
        }
    }
    let in_place =
        sampled || (in_place_maybe && packer.end() > len - len / framing::IN_PLACE_SAVING);
    if in_place {
        packer = extent_frame::Packer::in_place(sectors.clone());
        let raw_parts = parts.iter().zip(0..).map(|(read, part)| {
            debug_assert_eq!(read.seen.part.len, (len - part * PART).min(PART), "part {part}");
            read.seen.part
        });
        packer.push_raw_parts(raw_parts);
    }
    drop(parts);
    let end = packer.end();
    let (tail, parts) = packer.finish_parts(footer);
    timing.took(framing_phase::COMPRESS);
    let framed = match in_place {
        true => frame_in_place(dir, (raw_path, raw.file()), path, end, &tail)?,
        false => None,
    };
    let how = How { in_place: framed.is_some(), len, read, held };
    let unpacked = crate::framed::unpacked_for(dir.host());
    let framed = match framed {
        Some(file) => Framed::new(file, parts, unpacked),
        None => {
            let file = create_fresh_framing(dir, path)?;
            // Where the framed file is in its directory, not yet written: whole only once its
            // framing ends, which its cell says ([`LocalCell::framing`](crate::LocalCell::framing),
            // TASK-189).
            fail::fail_point!("segments::framing");
            // cladefs: written, its writing back left to the making durable after, which writes
            // it back a piece at a time before it syncs it ([`make_durable`], TASK-401).
            // When an in-place framing fell back because `Dir::link` is unsupported, `tail` is an
            // `Encryption::Sectors` tail covering the raw XTS sectors `0..len` (not `packed`), so
            // copy the raw sectors into the fresh file before writing `tail` (board 14726,
            // board 15273).
            if in_place {
                let mut at = 0u64;
                while at < len {
                    let take = (len - at).min(PART) as usize;
                    let buf = crate::framed::read_aligned(&**raw.file(), at, take)?;
                    write_framed(&file, buf.as_slice(), at)?;
                    at += take as u64;
                }
            } else {
                write_framed(&file, &packed, 0)?;
            }
            write_framed(&file, &tail, end)?;
            Framed::new(Arc::new(file), parts, unpacked)
        }
    };
    timing.took(framing_phase::WRITE);
    SEGMENT_CLOSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = started.elapsed().as_nanos() as u64;
    SEGMENT_CLOSE_NS.fetch_add(nanos, std::sync::atomic::Ordering::Relaxed);
    Ok((Arc::new(framed), how))
}

/// cladefs: how a segment was framed, as its framing's warning says it (TASK-400): in place or in a
/// copy, of how many bytes of data, and how many of them it read, those a look ahead saw not; and
/// how many it took packed ahead, held.
pub(crate) struct How {
    in_place: bool,
    len: u64,
    read: u64,
    held: u64,
}

impl std::fmt::Display for How {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mib = |bytes: u64| bytes as f64 / (1 << 20) as f64;
        let how = if self.in_place { "in place" } else { "in a copy" };
        let (len, read, held) = (mib(self.len), mib(self.read), mib(self.held));
        write!(f, "{how}, {len:.1} MiB, {read:.1} MiB read, {held:.1} MiB held")
    }
}

/// cladefs: writes `bytes` at `offset` in `file`, a segment's framed file, or its tail: counted, as
/// framed ([`crate::written`]).
fn write_framed<F: File>(file: &F, bytes: &[u8], offset: u64) -> io::Result<()> {
    file.write_at(bytes, offset)?;
    crate::written::wrote(crate::written::Kind::Framed, bytes.len());
    Ok(())
}

/// cladefs: frames a segment's data, `raw`, its raw file at `raw_path`, its parts stored raw, in
/// place ([`frame_segment`]), the file as it stores them, encrypted or not: `tail` appended at
/// `end`, the end of its data, in the clear as any object's tail is (TASK-411.23), which the making
/// durable after writes back (TASK-401: written back here, a tail of a few KiB waited 1.5 s behind
/// the disk's queue); and the file linked at `path`, its framed file's. Its raw path goes once the
/// commits its footer names are durable, as a raw file does ([`Segments::raw`]): an opening finding
/// the framed file torn closes the segment again from its raw file and log, as one framed in a
/// copy. None if `dir` links no files.
/// Creates a framing file at `path`, removing any partial leftover from an earlier transient
/// failure whose cleanup unlink failed so retries never hit `EEXIST` (board 15015, review 245).
fn create_fresh_framing<D: Dir>(dir: &D, path: &str) -> io::Result<D::File> {
    match dir.create(path, true) {
        Ok(file) => Ok(file),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            dir.remove(path)?;
            dir.create(path, true)
        }
        Err(err) => Err(err),
    }
}

/// Hard-links `raw_path` at framing path `path`, removing any partial leftover on `AlreadyExists`
/// (board 15015, review 245).
fn link_fresh_framing<D: Dir>(dir: &D, raw_path: &str, path: &str) -> io::Result<()> {
    match dir.link(raw_path, path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            dir.remove(path)?;
            dir.link(raw_path, path)
        }
        Err(err) => Err(err),
    }
}

fn frame_in_place<D: Dir>(
    dir: &D,
    (raw_path, raw): (&str, &Arc<D::File>),
    path: &str,
    end: u64,
    tail: &[u8],
) -> Result<Option<Arc<D::File>>, Error> {
    write_framed(&**raw, tail, end)?;
    match link_fresh_framing(dir, raw_path, path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::Unsupported => return Ok(None),
        Err(err) => return Err(Error::new(err).context(format!("linking {raw_path} at {path}"))),
    }
    // As a framed file in its directory, not yet synced.
    fail::fail_point!("segments::framing");
    IN_PLACE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(Some(raw.clone()))
}

/// What commit `changes` made, as the footer of `segment`, the open segment, names it: the extents
/// it sealed or moved, which the cell holds as of it, `extents`, each in one run of `segment`
/// or in a file of its own, the cell's, by its sequence number; and of its frees, those of
/// extents a commit held, which the cell spent, if its own: so that the footer's readers spend
/// all it frees, as the cell did (TASK-160.15). Those of extents written in it, open, it frees
/// not: no commit held them, nor names them, and the cell writes them again. Those held
/// elsewhere, in the bucket, it names not. The rest of its contents are its caller's. cladefs: and
/// apart, by their segments, the runs of those it sealed in one run of a segment of `full`, filled
/// since the last commit, which it goes on with past them (TASK-92.41).
fn commit_contents(
    (segment, full): (SegmentId, &[SegmentId]),
    changes: &[Change],
    extents: &Extents,
) -> Result<(Contents, BTreeMap<SegmentId, Vec<Run>>), Error> {
    let held = held_frees(changes);
    let (mut touched, mut frees) = (BTreeSet::new(), BTreeSet::new());
    for change in changes {
        match change {
            Change::Write { extent, .. }
            | Change::WriteOwn { extent, .. }
            | Change::Move { extent, .. }
            | Change::MoveOwn { extent } => {
                touched.insert(*extent);
            }
            Change::Free(extent) => {
                touched.remove(extent);
                if held.contains(extent) {
                    frees.insert(*extent);
                }
            }
        }
    }
    let mut contents = Contents { frees: frees.into_iter().collect(), ..Contents::default() };
    let mut continued: BTreeMap<SegmentId, Vec<Run>> = BTreeMap::new();
    for extent in touched {
        let entry = extents.get(&extent).expect("touched and held").into_cow();
        match &entry.data {
            Data::Pieces(pieces) => {
                let [piece] = pieces[..] else { bail!("{extent:?} is not sealed in one run") };
                let run = (extent, piece.offset, entry.len);
                if piece.segment == segment {
                    contents.extents.push(run);
                } else {
                    ensure!(
                        full.contains(&piece.segment),
                        "{extent:?} is sealed in another segment"
                    );
                    continued.entry(piece.segment).or_default().push(run);
                }
            }
            Data::Own => {
                ensure!(extent.cell == segment.cell, "{extent:?} is another cell's");
                contents.own.push((extent.sequence, entry.len));
            }
            Data::Bucket(_) => {}
        }
    }
    Ok((contents, continued))
}

/// cladefs: a run of a segment's data an extent is sealed in: the extent, the run's offset and its
/// length, as footers name them.
type Run = (ExtentId, u64, u64);

/// What the commits since a segment opened made, as its footer says: their contents
/// ([`commit_contents`]) folded, each over those before, so that applying it to the cell's state
/// as of any of those commits gives its state as of the last. cladefs: one fold, of the commits as
/// they are made and of the records of a segment's log of them alike (TASK-165.9).
#[derive(Default)]
struct Window {
    /// Its first commit's epoch.
    first: u64,
    /// cladefs: its last commit's, if it has one: the commit its footer names (TASK-92.41).
    last: Option<u64>,
    /// The cell whose extents are stored on their own.
    cell: u64,
    /// The extents its commits sealed, which the cell holds as of its last, where they sealed
    /// them: in a run of its segment's data, at an offset, of a length, or on their own, of a
    /// length.
    sealed: BTreeMap<ExtentId, (Option<u64>, u64)>,
    /// Running sum of lengths across `sealed`, kept in sync by [`Window::fold`] so
    /// [`Segments::open_bytes`] is O(1) instead of scanning every sealed extent per commit.
    sealed_bytes: u64,
    /// Running sum of own-file extent lengths (`offset == None`) in `sealed`, kept in sync by
    /// [`Window::try_fold`] so [`Segments::max_close_wal_bytes`] is O(1) (review 1036 #5667).
    own_bytes: u64,
    /// The extents they freed.
    frees: BTreeSet<ExtentId>,
    /// The root and capacity they set last, if any did.
    root: Option<Vec<u8>>,
    capacity: Option<u64>,
    /// cladefs: the versions cut at their ends (TASK-476).
    versions: Vec<NewVersion>,
    /// cladefs: the runs of the commit its segment's footer goes on with, which the segments after
    /// it end, if any: the last thing it folds (TASK-92.41).
    continued: Option<Continued>,
}

impl Window {
    fn starting(cell: u64, first: u64) -> Self {
        Self { first, cell, ..Self::default() }
    }

    /// Folds `commit`'s contents over those of the commits before it: its frees take out what
    /// they sealed, and are the footer's; what it seals is no free of the footer's, though freed
    /// before, as readers apply its frees after its extents (TASK-79.1).
    fn fold(&mut self, commit: &Contents) {
        self.try_fold(commit).expect("live segment window fold invariants")
    }

    /// Fallible [`Window::fold`] for untrusted WAL recovery records: checks cumulative byte sums
    /// against `u64` overflow and refuses multiple continued commits in one segment (review 388
    /// #2344).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn try_fold(&mut self, commit: &Contents) -> Result<(), Error> {
        for extent in &commit.frees {
            if let Some((offset, len)) = self.sealed.remove(extent) {
                self.sealed_bytes = self
                    .sealed_bytes
                    .checked_sub(len)
                    .ok_or_else(|| anyhow::anyhow!("segment window sealed bytes underflow"))?;
                if offset.is_none() {
                    self.own_bytes = self
                        .own_bytes
                        .checked_sub(len)
                        .ok_or_else(|| anyhow::anyhow!("segment window own bytes underflow"))?;
                }
            }
            self.frees.insert(*extent);
        }
        let own = commit
            .own
            .iter()
            .map(|&(sequence, len)| (ExtentId::new(self.cell, sequence), (None, len)));
        let runs =
            commit.extents.iter().map(|&(extent, offset, len)| (extent, (Some(offset), len)));
        for (extent, sealed) in runs.chain(own).collect::<Vec<_>>() {
            self.frees.remove(&extent);
            if let Some((prev_off, prev)) = self.sealed.insert(extent, sealed) {
                self.sealed_bytes = self
                    .sealed_bytes
                    .checked_sub(prev)
                    .ok_or_else(|| anyhow::anyhow!("segment window sealed bytes underflow"))?;
                if prev_off.is_none() {
                    self.own_bytes = self
                        .own_bytes
                        .checked_sub(prev)
                        .ok_or_else(|| anyhow::anyhow!("segment window own bytes underflow"))?;
                }
            }
            self.sealed_bytes = self
                .sealed_bytes
                .checked_add(sealed.1)
                .ok_or_else(|| anyhow::anyhow!("segment window sealed bytes overflow"))?;
            if sealed.0.is_none() {
                self.own_bytes = self
                    .own_bytes
                    .checked_add(sealed.1)
                    .ok_or_else(|| anyhow::anyhow!("segment window own bytes overflow"))?;
            }
        }
        if commit.root.is_some() {
            self.root.clone_from(&commit.root);
        }
        if commit.capacity.is_some() {
            self.capacity = commit.capacity;
        }
        self.versions.extend_from_slice(&commit.versions);
        if let Some(&last) = commit.commits.last() {
            self.last = Some(epoch_of(last));
        }
        if let Some(continued) = &commit.continued {
            ensure!(self.continued.is_none(), "a segment goes on with two commits");
            self.continued = Some(continued.clone());
        }
        Ok(())
    }

    /// The footer's contents, of `commits`, naming `next_sequence`.
    fn contents(self, commits: Vec<u64>, next_sequence: u64) -> Contents {
        let (mut extents, mut own) = (Vec::new(), Vec::new());
        for (extent, (offset, len)) in self.sealed {
            match offset {
                Some(offset) => extents.push((extent, offset, len)),
                None => own.push((extent.sequence, len)),
            }
        }
        Contents {
            commits,
            extents,
            own,
            frees: self.frees.into_iter().collect(),
            root: self.root,
            next_sequence,
            capacity: self.capacity,
            continued: self.continued,
            versions: self.versions,
        }
    }
}

/// cladefs: the contents of a segment of `cell`'s whose commits' contents are `commits`, in order,
/// as its footer names them: their last commit, and the largest next sequence number they name
/// (TASK-165.9). The one fold of a segment's commits ([`Window`]), of a log of them as of the
/// commits as they are made. Fails if cumulative lengths overflow `u64`, multiple records continue
/// commits, or the folded contents fail [`Contents::validate`] (review 388 #2344).
pub(crate) fn fold(cell: u64, commits: &[Contents]) -> Result<Contents, Error> {
    let mut window = Window::starting(cell, 0);
    for commit in commits {
        window.try_fold(commit)?;
    }
    // cladefs: the last a commit's record names: a segment's last record may go on with a commit,
    // naming none (TASK-92.41).
    let last = commits.iter().rev().find(|commit| !commit.commits.is_empty());
    let last = last.map_or(Vec::new(), |last| last.commits.clone());
    let next_sequence = commits.iter().map(|commit| commit.next_sequence).max().unwrap_or(0);
    let contents = window.contents(last, next_sequence);
    contents.validate().context("folded segment contents")?;
    Ok(contents)
}

/// cladefs: writes the header of `segment`'s log, its records salted `salt`, to `log`, and syncs it
/// (`wal::log_header_as`), MACed by `encryption`, tagged with cell-directory version `format`.
fn write_header<F: File>(
    log: &F,
    salt: u64,
    segment: SegmentId,
    encryption: &RawEncryption,
    format: u32,
) -> io::Result<()> {
    let header = log_header_as(salt, segment, encryption, format);
    log.write_at(&header, 0)?;
    crate::written::wrote(crate::written::Kind::Log, header.len());
    log.sync()
}

/// cladefs: creates (or recycles `spare` into) `segment`'s log file in `dir`, writing and syncing
/// its salted header before renaming any spare so a crash never leaves a previous segment's header
/// under `segment`'s name (TASK-301, TASK-310 crash round 270, board 11709). Called off
/// `LocalCell::state` lock by the first flush appending records to `segment` (board 1770).
pub(crate) fn create_log_file<D: Dir>(
    dir: &D,
    segment: SegmentId,
    salt: u64,
    encryption: &RawEncryption,
    spare: Option<SegmentId>,
) -> Result<Arc<D::File>, Error> {
    let path = log_path(segment);
    let format = crate::layout::format_for_dir(dir);
    let headed = |log: D::File| -> io::Result<D::File> {
        write_header(&log, salt, segment, encryption, format)?;
        Ok(log)
    };
    let create_fresh = || -> io::Result<D::File> {
        let log = match dir.create(&path, false) {
            Ok(log) => log,
            // An earlier attempt created the file before `write_header` failed transiently
            // (board 15015): open and overwrite its header rather than failing with EEXIST.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => dir.open(&path, false)?,
            Err(err) => return Err(err),
        };
        if let Err(err) = write_header(&log, salt, segment, encryption, format) {
            // Remove the unheaded file so a retry starts cleanly; ignore remove failure since the
            // AlreadyExists arm above handles a leftover file.
            let _ = dir.remove(&path);
            return Err(err);
        }
        Ok(log)
    };
    let reused = spare.map(|spare| {
        let spare = spare_path(spare);
        let log = headed(dir.open(&spare, false)?)?;
        dir.rename(&spare, &path)?;
        Ok::<_, io::Error>(log)
    });
    let log = match reused {
        Some(Ok(log)) => log,
        Some(Err(error)) => {
            log::warn!("extent store: reusing a spare log for {segment:?}: {error}");
            create_fresh()?
        }
        None => create_fresh()?,
    };
    Ok(Arc::new(log))
}

/// cladefs: the phase and encryption of a new open segment, `segment`, creating only its raw file
/// in `dir` with zero `fsync`s under `LocalCell::state` lock (board 11709, board 1770). Its log
/// file is created lazily off the state lock on the first flush recording commits in it
/// ([`create_log_file`]).
fn create_open<D: Dir>(
    dir: &D,
    segment: SegmentId,
    encrypting: bucket_cell::layout::EncryptionKey<'_>,
) -> Result<(Phase<D::File>, Arc<RawEncryption>), Error> {
    // cladefs: encrypted, as every cell is, under its cell's newest DEK (TASK-411.5).
    let encryption = new_encryption(encrypting);
    let path = open_segment_path(segment);
    let file = match dir.create(&path, true) {
        Ok(file) => file,
        // An earlier rotation attempt created the inode before metadata/cache initialization
        // failed transiently (board 15015, review 245): remove the empty leftover and recreate.
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            dir.remove(&path)?;
            dir.create(&path, true)?
        }
        Err(err) => return Err(err.into()),
    };
    let raw = Arc::new(RawFile::new(file, encryption.clone()));
    Ok((Phase::Open { raw }, encryption))
}

/// cladefs: the encryption of a new segment's raw file and log, under `encrypting`'s DEK, its
/// cell's newest, from a salt of their own (TASK-411.5).
fn new_encryption((dek, key): bucket_cell::layout::EncryptionKey<'_>) -> Arc<RawEncryption> {
    Arc::new(RawEncryption::new(dek, key))
}

/// The cell's epoch of the last commit of the segment whose footer is `footer`. cladefs: the one it
/// goes on with, if any, past those it ends, its data that commit's too: it uploads once that
/// commit is durable, and is acknowledged once it is (TASK-92.41).
pub(crate) fn footer_last(footer: &Footer) -> u64 {
    let contents = &footer.contents;
    let continued = contents.continued.as_ref().map(|continued| continued.commit);
    continued.or(contents.commits.last().copied()).map_or(0, epoch_of)
}

/// The footer of a closed segment, `bytes`: none if the segment closed with none, as one whose
/// footer named commits not durable, which opening its cell closes again.
pub(crate) fn segment_footer(bytes: &[u8]) -> Result<Option<Footer>, Error> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(Footer::decode(bytes, bucket_cell::layout::FORMAT).context("a segment's footer")?))
}

/// cladefs: the segments this process's cells closed, and the nanoseconds closing them took.
static SEGMENT_CLOSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
// The process's count, every simulated host's together, as a process's metrics are.
static SEGMENT_CLOSE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// cladefs: of those, the segments framed in place ([`frame_in_place`], TASK-310).
// The process's count, every simulated host's together, as a process's metrics are.
static IN_PLACE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// cladefs: the bytes of segments' data their framings read (TASK-400).
// The process's count, every simulated host's together, as a process's metrics are.
static FRAMING_READ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cladefs: the bytes of segments' data this process's cells' framings read since it started, and
/// the bytes looks ahead at their parts read as they filled, which framings in place read no more
/// (TASK-400).
pub fn framing_reads() -> (u64, u64) {
    let read = FRAMING_READ.load(std::sync::atomic::Ordering::Relaxed);
    (read, framing::seen_ahead())
}

/// cladefs: how many segments this process's cells framed in place since it started, none of their
/// parts compressing, their data written once (TASK-310).
pub fn segments_framed_in_place() -> u64 {
    IN_PLACE.load(std::sync::atomic::Ordering::Relaxed)
}

/// cladefs: the commits this process's cells made that spanned segments, closing segments filled
/// since the commit before ([`Segments::close_full`], TASK-92.41).
static SPANNING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cladefs: how many commits this process's cells made since it started that spanned segments
/// (TASK-92.41): what tests of random workloads count, to see that they make such commits.
pub fn commits_spanning_segments() -> u64 {
    SPANNING.load(std::sync::atomic::Ordering::Relaxed)
}

/// cladefs: how many segments this process's cells closed since it started, and the nanoseconds
/// framing them took: their data read, framed and written, off the commits that closed them, and
/// off the cell's locks for those closed between commits
/// ([`LocalCell::close_now`](crate::LocalCell::close_now)'s).
pub fn segment_closes() -> (u64, u64) {
    let load =
        |count: &std::sync::atomic::AtomicU64| count.load(std::sync::atomic::Ordering::Relaxed);
    (load(&SEGMENT_CLOSES), load(&SEGMENT_CLOSE_NS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir::read_file;
    use crate::framed::read_whole;
    use crate::layout::create_cell_dirs;
    use crate::{HeldParts, MemDir, MemFile};

    const BLOCK: u64 = SECTOR;
    const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);

    fn segment(number: u64) -> SegmentId {
        SegmentId { cell: CELL.id, number }
    }

    /// The segments of a cell with none closed, `open_files` of whose files stay open.
    fn opened(dir: &MemDir, open_files: usize) -> Segments<MemFile> {
        create_cell_dirs(dir, CELL.id).unwrap();
        let chain = Chain::new(CELL, 0, 0, 0);
        Segments::open(
            dir,
            (CELL.id, BTreeMap::new()),
            (0, 0, chain),
            (open_files, bucket_cell::testing::ring([CELL])),
            false,
        )
        .unwrap()
    }

    /// `unframed`, framed and made durable, as a cell's framings make it ([`make_durable`]).
    fn framed_durably(dir: &MemDir, unframed: Unframed<MemFile>) -> Arc<Framed<MemFile>> {
        let number = unframed.number();
        let framed = unframed.frame(dir, Vec::new()).unwrap();
        make_durable(dir, CELL.id, (&[(number, framed.clone())], false, &[false]), Instant::now())
            .unwrap();
        framed
    }

    /// Writes a block of `byte`s to the open segment, which holds it, and returns its piece.
    fn write(segments: &mut Segments<MemFile>, byte: u8) -> Piece {
        let (number, file, at) = segments.reserve(BLOCK).unwrap();
        file.write_at(&[byte; BLOCK as usize], at).unwrap();
        segments.held(number, (at, BLOCK));
        Piece { segment: number, offset: at, extent_offset: 0, len: BLOCK }
    }

    /// Segment `number`'s data, as its file holds it.
    /// TASK-400: looks ahead at `seeing`, parts of segments written whole, as the cell's framer
    /// does, holding in `held` those it packs.
    fn look_ahead(
        segments: &mut Segments<MemFile>,
        held: &Arc<HeldParts>,
        seeing: Vec<(SegmentId, u64)>,
    ) {
        for (number, part) in seeing {
            let (raw, look, raw_only) = segments.see(number).expect("a part to look at");
            if raw_only {
                let seen = framing::see_raw(&*raw, part).unwrap();
                segments.saw(number, part, seen, None);
            } else {
                let (seen, packed) = framing::see(&*raw, part, look).unwrap();
                segments.saw(number, part, seen, packed.map(|packed| held.hold(packed)));
            }
        }
    }

    fn data(segments: &mut Segments<MemFile>, dir: &MemDir, number: SegmentId) -> Vec<u8> {
        match segments.source(dir, number).unwrap() {
            Source::Raw(file) => read_file(&*file, crate::MAX_RAW_SEGMENT_BYTES).unwrap(),
            Source::Framed(framed) => extent_frame::data(
                &read_whole(&*framed.file).unwrap(),
                &bucket_cell::testing::ring([CELL]).of(CELL.id),
            )
            .unwrap(),
        }
    }

    /// A closed segment is read from its raw file while it is being framed, which its phase keeps
    /// open, and from its framed file once framed, which closes once idle: as more files are open
    /// than allowed, and no read uses it. The open segment's never does.
    #[test]
    fn closing_frames_through_framing_to_closed() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 1);
        write(&mut segments, 1);
        let Source::Raw(raw) = segments.source(&dir, segment(0)).unwrap() else {
            panic!("the open segment is read framed")
        };
        let unframed = segments.close(&dir, 1, 0).unwrap();
        // Two files open, the most one: but that being framed stays open.
        assert!(segments.is_framing(segment(0)));
        let Source::Raw(read) = segments.source(&dir, segment(0)).unwrap() else {
            panic!("a segment being framed is read framed")
        };
        assert!(Arc::ptr_eq(&read, &raw));
        drop((read, raw));

        let framed = framed_durably(&dir, unframed);
        segments.framed(segment(0), framed.clone());
        assert!(!segments.is_framing(segment(0)));
        let Source::Framed(read) = segments.source(&dir, segment(0)).unwrap() else {
            panic!("a segment framed is read raw")
        };
        assert!(Arc::ptr_eq(&read, &framed));
        let reading = framed.file.clone();
        let first = Arc::downgrade(&framed);
        drop((read, framed));

        // Read meanwhile, it stays open as the next closes.
        write(&mut segments, 2);
        let unframed = segments.close(&dir, 2, 0).unwrap();
        assert!(first.upgrade().is_some());
        drop(reading);
        segments.framed(segment(1), framed_durably(&dir, unframed));

        // Idle, it closed as the next was framed, the least lately read; that being framed and the
        // open one stay open.
        write(&mut segments, 3);
        let unframed = segments.close(&dir, 3, 0).unwrap();
        assert!(first.upgrade().is_none());
        assert!(matches!(segments.source(&dir, segment(2)).unwrap(), Source::Raw(_)));
        assert!(matches!(segments.source(&dir, segment(3)).unwrap(), Source::Raw(_)));
        // Opened again, framed.
        assert!(matches!(segments.source(&dir, segment(0)).unwrap(), Source::Framed(_)));
        let first_bytes = [0, 1, 2].map(|number| data(&mut segments, &dir, segment(number))[0]);
        assert_eq!(first_bytes, [1, 2, 3]);
        drop(unframed);
    }

    /// cladefs: the open segment takes whole sectors only: what is not is refused, the segment
    /// unchanged, the next write going where it would have (TASK-411.8).
    #[test]
    fn open_segments_take_whole_sectors() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        let refused = segments.reserve(SECTOR / 8).map(|_| ()).unwrap_err();
        assert_eq!(refused, Unsectored { offset: 0, len: 512 });
        let refused = segments.append(SECTOR + 1).map(|_| ()).unwrap_err();
        assert_eq!(refused, Unsectored { offset: 0, len: 4097 });
        assert_eq!(write(&mut segments, 1).offset, 0);
        assert_eq!(segments.append(SECTOR).unwrap().1, SECTOR);
        assert_eq!(segments.reserve(SECTOR).unwrap().2, 2 * SECTOR);
    }

    /// cladefs: TASK-400: a segment's parts packed ahead are held while the parts seen say it will
    /// be framed in a copy, and let go of all at once when they say it will be framed in place: a
    /// part of text held, then, noise outweighing it, none, nor any after; its framing takes no
    /// hold.
    #[test]
    fn parts_held_go_once_the_segment_looks_in_place() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        let held = HeldParts::new();
        let bytes = |seed: u64, text: bool| -> Vec<u8> {
            let mut state = (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let words = (0..PART / 8).map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            });
            let noise = words.flat_map(u64::to_le_bytes);
            noise.map(|byte| if text { b'a' + byte % 16 } else { byte }).collect()
        };
        let mut held_bytes = Vec::new();
        for part in 0..12 {
            let (number, file, at) = segments.reserve(PART).unwrap();
            file.write_at(&bytes(part, part == 0), at).unwrap();
            segments.held(number, (at, PART));
            let seeing = segments.take_seeing();
            look_ahead(&mut segments, &held, seeing);
            held_bytes.push(held.bytes());
        }
        assert!(held_bytes[0] > 0 && held_bytes[0] < PART, "the text, compressed: {held_bytes:?}");
        assert!(held_bytes[6] > held_bytes[0], "noise held raw, the parts seen saving enough");
        assert_eq!(held_bytes[11], 0, "{held_bytes:?}");
        let ahead = segments.take_seen(segment(0));
        assert_eq!(ahead.len(), 12);
        assert!(ahead.iter().flatten().all(|looked| looked.held.is_none()));
    }

    /// cladefs: TASK-400: each part of a segment is looked at ahead once its last write ended, the
    /// writes to it ending in any order, or appended; its framing takes what was seen, after which
    /// nothing is, and frames it in place reading only the parts not seen, its last, part written,
    /// its data the same as framed from its raw file alone. Before, a framing read its whole raw
    /// file back as it closed.
    #[test]
    fn framings_in_place_read_only_the_parts_not_seen_ahead() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        // Bytes that don't compress, of the place they go.
        let noise = |at: u64, len: u64| -> Vec<u8> {
            let mut state = (at + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let words = (0..len / 8).map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            });
            words.flat_map(u64::to_le_bytes).collect()
        };
        let reserved = |segments: &mut Segments<MemFile>, len| {
            let (number, file, at) = segments.reserve(len).unwrap();
            file.write_at(&noise(at, len), at).unwrap();
            (number, at, len)
        };
        let (half, whole) = (PART / 2, PART);
        // Part 0 in two writes, the later ending first; part 1 in one; part 2 appended; part 3 a
        // block, never whole.
        let first = reserved(&mut segments, half);
        let second = reserved(&mut segments, half);
        segments.held(second.0, (second.1, second.2));
        assert_eq!(segments.take_seeing(), [], "part 0 half written");
        segments.held(first.0, (first.1, first.2));
        let one = reserved(&mut segments, whole);
        segments.held(one.0, (one.1, one.2));
        let (file, at) = segments.append(whole).unwrap();
        file.write_at(&noise(at, whole), at).unwrap();
        segments.appended(segment(0), at, whole);
        let last = reserved(&mut segments, BLOCK);
        segments.held(last.0, (last.1, last.2));
        let seeing = segments.take_seeing();
        assert_eq!(seeing, [(segment(0), 0), (segment(0), 1), (segment(0), 2)]);
        let held = HeldParts::new();
        look_ahead(&mut segments, &held, seeing);
        assert_eq!(held.bytes(), 0, "noise, framed in place, held not");
        let unframed = segments.close(&dir, 1, 0).unwrap();
        let raw_data = data(&mut segments, &dir, segment(0));
        let seen = segments.take_seen(segment(0));
        assert_eq!(seen.iter().map(Option::is_some).collect::<Vec<_>>(), [true; 3]);
        assert!(segments.see(segment(0)).is_none(), "its framing took what was seen");
        // What the framing read, not the audit's reading again of what was seen (`framing::read`).
        let before = (framing_reads().0, segments_framed_in_place());
        let framed = unframed.frame(&dir, seen).unwrap();
        assert_eq!(framing_reads().0 - before.0, BLOCK, "the last part alone read");
        assert_eq!(segments_framed_in_place() - before.1, 1, "framed in place");
        make_durable(
            &dir,
            CELL.id,
            (&[(segment(0), framed.clone())], false, &[false]),
            Instant::now(),
        )
        .unwrap();
        segments.framed(segment(0), framed.clone());
        let decoded = extent_frame::data(
            &read_whole(&*framed.file).unwrap(),
            &bucket_cell::testing::ring([CELL]).of(CELL.id),
        )
        .unwrap();
        assert_eq!(decoded, raw_data, "framed as it was written");
    }

    /// cladefs: board 11365: ephemeral segments always frame in place (board 6905), so their
    /// completed parts are hashed raw-only ahead of close without holding packed buffers and
    /// closing reads only the un-seen trailing partial part back from disk.
    #[test]
    fn ephemeral_framings_read_only_the_parts_not_seen_ahead() {
        let dir = MemDir::new();
        create_cell_dirs(&dir, CELL.id).unwrap();
        let chain = Chain::new(CELL, 0, 0, 0);
        let mut segments = Segments::open(
            &dir,
            (CELL.id, BTreeMap::new()),
            (0, 0, chain),
            (64, bucket_cell::testing::ring([CELL])),
            true,
        )
        .unwrap();
        // Compressible bytes: proves ephemeral look-ahead never packs or holds compressed buffers.
        for fill in [b'a', b'b', b'c'] {
            let (number, file, at) = segments.reserve(PART).unwrap();
            file.write_at(&vec![fill; PART as usize], at).unwrap();
            segments.held(number, (at, PART));
        }
        let (number, file, at) = segments.reserve(BLOCK).unwrap();
        file.write_at(&[b'z'; BLOCK as usize], at).unwrap();
        segments.held(number, (at, BLOCK));

        let seeing = segments.take_seeing();
        assert_eq!(seeing, [(segment(0), 0), (segment(0), 1), (segment(0), 2)]);
        let held = HeldParts::new();
        look_ahead(&mut segments, &held, seeing);
        assert_eq!(held.bytes(), 0, "ephemeral look-ahead never holds packed parts");

        let unframed = segments.close(&dir, 1, 0).unwrap();
        let raw_data = data(&mut segments, &dir, segment(0));
        let seen = segments.take_seen(segment(0));
        assert_eq!(seen.iter().map(Option::is_some).collect::<Vec<_>>(), [true; 3]);
        let before = framing_reads().0;
        let framed = unframed.frame(&dir, seen).unwrap();
        assert_eq!(framing_reads().0 - before, BLOCK, "only the trailing partial part read");
        make_durable(
            &dir,
            CELL.id,
            (&[(segment(0), framed.clone())], false, &[false]),
            Instant::now(),
        )
        .unwrap();
        segments.framed(segment(0), framed.clone());
        let decoded = extent_frame::data(
            &read_whole(&*framed.file).unwrap(),
            &bucket_cell::testing::ring([CELL]).of(CELL.id),
        )
        .unwrap();
        assert_eq!(decoded, raw_data, "framed as it was written");
    }

    /// The segments of an encrypted cell, under `dek`, with none closed, and its keys.
    fn encrypted_opened(dir: &MemDir, dek: [u8; 32]) -> (Segments<MemFile>, Arc<Ring>) {
        create_cell_dirs(dir, CELL.id).unwrap();
        let chain = Chain::new(CELL, 0, 0, 0);
        let keys =
            Ring::encrypting_for_tests(CELL.id, 1, extent_frame::Secret::from_bytes(&dek), []);
        let tracked = (CELL.id, BTreeMap::new());
        let segments =
            Segments::open(dir, tracked, (0, 0, chain), (64, keys.clone()), false).unwrap();
        (segments, keys)
    }

    /// `len` bytes of xorshift64's, from `seed`: noise, or, if `text`, letters at random, sixteen
    /// of them, which compress by about half.
    fn bytes_of(seed: u64, len: u64, text: bool) -> Vec<u8> {
        let mut state = (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let words = (0..len / 8).map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        });
        let noise = words.flat_map(u64::to_le_bytes);
        noise.map(|byte| if text { b'a' + byte % 16 } else { byte }).collect()
    }

    /// Whether any file of `dir` holds a sector's first 32 bytes of `data`, in the clear.
    fn in_the_clear(dir: &MemDir, data: &[u8]) -> Vec<String> {
        let pieces: std::collections::HashSet<&[u8]> =
            data.chunks(SECTOR as usize).map(|sector| &sector[..32]).collect();
        (dir.files().into_iter())
            .filter(|(_, bytes)| bytes.windows(32).any(|window| pieces.contains(window)))
            .map(|(path, _)| path)
            .collect()
    }

    /// cladefs: TASK-400 in an encrypted cell (TASK-411.23, TASK-421): an encrypted segment's parts
    /// that compress, written whole or appended, are looked at ahead, packed and held, in the
    /// clear, in memory; its framing in a copy reads none of them back, and encrypts them under its
    /// object's key, the bytes it framed opening to its data under the cell's key. No file holds
    /// its data in the clear.
    #[test]
    fn encrypted_segments_parts_are_held_ahead_and_encrypted_framing() {
        let dir = MemDir::new();
        let (mut segments, keys) = encrypted_opened(&dir, [3; 32]);
        let text = bytes_of(1, 3 * PART, true);
        let (number, file, at) = segments.reserve(2 * PART).unwrap();
        file.write_at(&text[..2 * PART as usize], at).unwrap();
        segments.held(number, (at, 2 * PART));
        let (file, at) = segments.append(PART).unwrap();
        file.write_at(&text[2 * PART as usize..], at).unwrap();
        segments.appended(number, at, PART);
        let seeing = segments.take_seeing();
        assert_eq!(seeing, [(number, 0), (number, 1), (number, 2)]);
        let held = HeldParts::new();
        look_ahead(&mut segments, &held, seeing);
        let holding = held.bytes();
        assert!(holding > PART && holding < 2 * PART, "compressed, held: {holding}");
        let unframed = segments.close(&dir, 1, 0).unwrap();
        let ahead = segments.take_seen(number);
        assert_eq!(
            ahead.iter().map(|looked| looked.as_ref().unwrap().held.is_some()).collect::<Vec<_>>(),
            [true; 3]
        );
        let before = (framing_reads().0, segments_framed_in_place());
        let framed = unframed.frame(&dir, ahead).unwrap();
        assert_eq!(framing_reads().0 - before.0, 0, "none read back");
        assert_eq!(segments_framed_in_place() - before.1, 0, "framed in a copy");
        assert_eq!(held.bytes(), 0, "taken");
        let object = read_whole(&*framed.file).unwrap();
        assert!(object.len() < 2 * PART as usize, "compressed: {} bytes", object.len());
        let encryption = extent_frame::Frame::of(&object).unwrap().encryption;
        assert!(
            matches!(encryption, extent_frame::Encryption::Encrypted { key, .. } if key == extent_frame::KeyId { cell: CELL.id, generation: 1 }),
            "{encryption:?}"
        );
        assert_eq!(extent_frame::data(&object, &keys.of(CELL.id)).unwrap(), text);
        assert_eq!(in_the_clear(&dir, &text), Vec::<String>::new());
    }

    /// cladefs: TASK-411.23: an encrypted segment of noise is framed in place as a clear one is
    /// (TASK-310, TASK-400): its parts seen ahead as stored, the last alone read, its raw file its
    /// framed file, nothing of its data written again but its tail; the object of its raw file's
    /// XTS sectors, under the raw file's DEK and salt, which opens to its data under the cell's
    /// key, to none without it, and holds none of it in the clear.
    #[test]
    fn encrypted_segments_of_noise_are_framed_in_place() {
        let dir = MemDir::new();
        let (mut segments, keys) = encrypted_opened(&dir, [4; 32]);
        let noise = bytes_of(2, 3 * PART + BLOCK, false);
        let (number, file, at) = segments.reserve(3 * PART).unwrap();
        file.write_at(&noise[..3 * PART as usize], at).unwrap();
        segments.held(number, (at, 3 * PART));
        let (number, file, at) = segments.reserve(BLOCK).unwrap();
        file.write_at(&noise[3 * PART as usize..], at).unwrap();
        segments.held(number, (at, BLOCK));
        let raw = file.file().clone();
        let salt = file.sectors().salt();
        let held = HeldParts::new();
        let seeing = segments.take_seeing();
        look_ahead(&mut segments, &held, seeing);
        assert_eq!(held.bytes(), 0, "noise, held not");
        let unframed = segments.close(&dir, 1, 0).unwrap();
        let seen = segments.take_seen(number);
        let before = (framing_reads().0, segments_framed_in_place(), crate::written().framed);
        let framed = unframed.frame(&dir, seen).unwrap();
        assert_eq!(framing_reads().0 - before.0, BLOCK, "the last part alone read");
        assert_eq!(segments_framed_in_place() - before.1, 1, "framed in place");
        assert!(Arc::ptr_eq(&framed.file, &raw), "its raw file, its framed file");
        let object = read_whole(&*framed.file).unwrap();
        let tail = object.len() as u64 - noise.len() as u64;
        assert_eq!(crate::written().framed - before.2, tail, "its tail alone written");
        let frame = extent_frame::Frame::of(&object).unwrap();
        let key = extent_frame::KeyId { cell: CELL.id, generation: 1 };
        assert_eq!(frame.encryption, extent_frame::Encryption::Sectors { key, salt });
        assert_eq!(extent_frame::data(&object, &keys.of(CELL.id)).unwrap(), noise);
        let locked = extent_frame::data(&object, &extent_frame::NoKeys);
        assert_eq!(locked, Err(extent_frame::Error::NoKey(key)));
        assert_eq!(in_the_clear(&dir, &noise), Vec::<String>::new());
        make_durable(&dir, CELL.id, (&[(number, framed.clone())], false, &[false]), Instant::now())
            .unwrap();
        segments.framed(number, framed);
        let Source::Framed(read) = segments.source(&dir, number).unwrap() else { panic!() };
        let parts = &read.parts;
        let at = PART + 5;
        let range = parts.read(at..at + 100, |range| {
            let mut bytes = vec![0; (range.end - range.start) as usize];
            read.file.read_at(&mut bytes, range.start).unwrap();
            Ok::<_, extent_frame::Error>(bytes)
        });
        assert_eq!(range.unwrap(), &noise[at as usize..at as usize + 100]);
    }

    /// Reaping lets go of the closed segments acknowledged in the bucket no extent's data is in any
    /// more, which no write is in progress in: not the open segment, nor one being framed, nor one
    /// the write-ahead log holds, not yet acknowledged (TASK-165.9).
    #[test]
    fn reaping_keeps_open_framing_and_unacknowledged_segments() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        // Written, its write abandoned: no extent is in it.
        let (number, _, at) = segments.reserve(BLOCK).unwrap();
        segments.dropped(number, (at, BLOCK));
        let empty = segments.close(&dir, 1, 0).unwrap();
        // Holding an extent.
        let held = write(&mut segments, 1);
        let holding = segments.close(&dir, 2, 0).unwrap();
        // A write in progress, which a closing between commits did not wait for.
        let (writing, _, writing_at) = segments.reserve(BLOCK).unwrap();
        let unwritten = segments.close(&dir, 3, 0).unwrap();
        let reap = |segments: &mut Segments<MemFile>| segments.reap();
        for (number, unframed) in [(0, empty), (1, holding), (2, unwritten)] {
            segments.framed(segment(number), framed_durably(&dir, unframed));
        }
        // Not acknowledged, they stay.
        assert_eq!(reap(&mut segments), []);
        for number in 0..3 {
            let key = (number != 1).then_some("key");
            segments.acknowledge(segment(number), key);
        }
        assert_eq!(reap(&mut segments), [(segment(0), Some("key".to_owned()))]);
        segments.let_go(&held);
        segments.dropped(writing, (writing_at, BLOCK));
        let reaped = reap(&mut segments);
        assert_eq!(reaped, [(segment(1), None), (segment(2), Some("key".to_owned()))]);
        for number in 0..3 {
            assert!(!segments.tracked.contains_key(&segment(number)), "{number} tracked still");
        }
        assert!(segments.tracked.contains_key(&segments.open_segment()));
    }

    /// cladefs: a segment filled between commits takes no more writes, which go to the next, reads
    /// from its raw file, and is never reaped while it waits; the next commit seals in place what
    /// is one run in it, and closes it, its footer naming those runs as the commit's, which the
    /// open segment ends, after the commits made in it before it filled; its raw file synced by the
    /// commit's flush. One no extent's data is in is framed with no data, its footer alone
    /// (TASK-92.41; it was set aside, holding no commit, and reaped, TASK-79.2).
    #[test]
    fn segments_filled_wait_for_the_next_commit() {
        use crate::layout::Extent;
        use extent_frame::segment::tag;
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        let (first, second) = (ExtentId::new(CELL.id, 1), ExtentId::new(CELL.id, 2));
        let mut extents = Extents::over(Default::default(), None, CELL);
        let mut commit = |segments: &mut Segments<MemFile>, epoch, extent, piece: Piece| {
            let data = Data::Pieces(vec![piece]);
            extents.insert(extent, Extent { len: BLOCK, data: data.clone() });
            let changes = [Change::Write { extent, piece }];
            let records = segments.record(epoch, &changes, (None, None), &extents, epoch + 1);
            segments.place(extent, &data);
            records.unwrap()
        };
        let piece = write(&mut segments, 1);
        commit(&mut segments, 1, first, piece);
        let written = write(&mut segments, 2);
        segments.fill(&dir, 1).unwrap();
        assert!(segments.has_commits(1), "the commit made in it before it filled");
        segments.fill(&dir, 1).unwrap();
        assert_eq!(segments.open_segment(), segment(2));
        let Source::Raw(raw) = segments.source(&dir, segment(0)).unwrap() else {
            panic!("a segment filled is read framed")
        };
        assert_eq!(data(&mut segments, &dir, segment(0))[BLOCK as usize], 2);
        assert_eq!(write(&mut segments, 3).segment, segment(2));
        assert_eq!(Arc::strong_count(&raw), 2, "its phase holds its raw file");
        drop(raw);
        assert_eq!(segments.reap().len(), 0);
        // The next commit seals the second extent where it is, in the first segment filled.
        let records = commit(&mut segments, 2, second, written);
        let continued = |runs| Some(Continued { commit: tag(0, 2), extents: runs });
        let going_on = |runs| Contents { continued: continued(runs), ..Contents::default() };
        let ended = Contents { commits: vec![tag(0, 2)], next_sequence: 3, ..Contents::default() };
        let expected = vec![
            (segment(0), going_on(vec![(second, BLOCK, BLOCK)])),
            (segment(1), going_on(vec![])),
            (segment(2), ended),
        ];
        assert_eq!(records, expected);
        let closed = segments.close_full(2, 3);
        let footers: Vec<_> = closed.iter().map(|closed| closed.footer.contents.clone()).collect();
        let held = Contents {
            commits: vec![tag(0, 1)],
            extents: vec![(first, 0, BLOCK)],
            next_sequence: 3,
            ..going_on(vec![(second, BLOCK, BLOCK)])
        };
        assert_eq!(footers, [held, Contents { next_sequence: 3, ..going_on(vec![]) }]);
        assert_eq!(closed.iter().map(Unframed::len).collect::<Vec<_>>(), [2 * BLOCK, 0]);
        let mut syncs = Syncs::default();
        segments.take_syncs(&mut syncs);
        assert_eq!(syncs.counts().1, 3, "the raw files of the two filled and the open one");
        for unframed in closed {
            let number = unframed.number();
            segments.framed(number, framed_durably(&dir, unframed));
        }
        assert_eq!(data(&mut segments, &dir, segment(0))[BLOCK as usize], 2);
    }

    /// cladefs: board 11709 / board 1770: opening a new segment on `fill` or `close` creates only
    /// its raw file with zero file or directory syncs under `LocalCell::state` lock; its log file
    /// is created lazily off the lock via `take_log_init` + `create_log_file` (reusing spare logs
    /// when present), and `has_durable_log` flips true only after `log_entries_synced`.
    #[test]
    fn segments_open_syncing_nothing_and_create_logs_lazily() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        let headed = |number: u64| {
            let log = dir.open(&log_path(segment(number)), false).unwrap();
            let mut header = [0; crate::wal::LOG_HEADER];
            log.read_at(&mut header, 0).unwrap();
            crate::wal::log_salt(&header, segment(number)).is_some()
        };
        assert!(dir.list(&cell_dir(LOGS, CELL.id)).unwrap().is_empty(), "no eager log on open");
        assert!(!segments.has_durable_log(segment(0)));

        // Lazily create segment 0's log off lock.
        let LogInit::Create { salt, encryption, spare } = segments.take_log_init(segment(0)) else {
            panic!("expected lazy creation for segment 0");
        };
        assert_eq!(spare, None);
        let file = create_log_file(&dir, segment(0), salt, &encryption, spare).unwrap();
        segments.install_log(segment(0), file);
        assert!(headed(0));
        assert!(!segments.has_durable_log(segment(0)), "not durable until logs dir synced");
        segments.log_entries_synced(&[segment(0)]);
        assert!(segments.has_durable_log(segment(0)));
        assert!(matches!(segments.take_log_init(segment(0)), LogInit::Existing(_)));

        // Filling/closing opens the next segment with ZERO file or dir syncs under lock.
        write(&mut segments, 1);
        let before = dir.io();
        segments.fill(&dir, 1).unwrap();
        let after = dir.io();
        assert_eq!(after.synced_files - before.synced_files, 0, "fill syncs no files");
        assert_eq!(after.synced_dirs - before.synced_dirs, 0, "fill syncs no dirs");
        assert!(dir.open(&log_path(segment(1)), false).is_err(), "no eager log on fill");
        assert!(
            segments.has_durable_log(segment(0)),
            "filled segment retains durable-log state after dropping its open log FD"
        );
        assert!(
            matches!(segments.take_log_init(segment(0)), LogInit::Reopen { .. }),
            "filled segment drops its open log handle and reopens on demand (board 12887)"
        );

        // Recycling a spare log reuses it with segment 1's own salted header.
        dir.rename(&log_path(segment(0)), &spare_path(segment(0))).unwrap();
        segments.spare(segment(0));
        let LogInit::Create { salt, encryption, spare } = segments.take_log_init(segment(1)) else {
            panic!("expected lazy creation for segment 1");
        };
        assert_eq!(spare, Some(segment(0)));
        let file = create_log_file(&dir, segment(1), salt, &encryption, spare).unwrap();
        segments.install_log(segment(1), file);
        assert!(headed(1), "segment 1's recycled spare has segment 1's header");
        assert!(dir.open(&spare_path(segment(0)), false).is_err(), "spare consumed");
    }

    /// cladefs: a segment opened has its entries unsynced until a sync that began after it opened
    /// syncs them, a commit's flush's after it opened, or a making of it durable; one opened since
    /// stays so; and a making of segments durable syncs those of theirs alone (TASK-310,
    /// TASK-369).
    #[test]
    fn entries_stay_unsynced_until_synced_after_they_were_made() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        let all = || [0, 1, 2, 3].map(segment);
        write(&mut segments, 1);
        drop(segments.close(&dir, 1, 0).unwrap());
        assert_eq!(segments.unsynced_entries(all()), BTreeSet::from([segment(1)]));
        // The flush after it opened syncs them: the commit's syncs say so.
        let synced = segments.take_syncs(&mut Syncs::default());
        assert_eq!(synced, BTreeSet::from([segment(1)]));
        assert_eq!(
            segments.take_syncs(&mut Syncs::default()),
            BTreeSet::new(),
            "none closed since"
        );
        write(&mut segments, 2);
        drop(segments.close(&dir, 2, 0).unwrap());
        segments.entries_synced(&synced);
        assert_eq!(segments.unsynced_entries(all()), BTreeSet::from([segment(2)]));
        assert_eq!(segments.unsynced_entries([segment(1)]), BTreeSet::new(), "its own alone");
    }

    /// A commit syncs the open segment's file if it was written since the last commit, keeping
    /// its pages cached (TASK-92.23), and the directory of open segments if one closed, but not of
    /// framed ones, which framings sync (TASK-310), nor of logs, which flushes creating logs sync
    /// (board 11709); cladefs: and the raw file of one closed, if written since, which its commits'
    /// records name the data of (TASK-165.9).
    #[test]
    fn only_written_open_segments_are_synced() {
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        let syncs = |segments: &mut Segments<MemFile>| {
            let mut syncs = Syncs::default();
            segments.take_syncs(&mut syncs);
            (syncs.counts(), syncs.dirs().iter().cloned().collect::<Vec<_>>())
        };
        assert_eq!(syncs(&mut segments), ((0, 0), vec![]));
        write(&mut segments, 1);
        assert_eq!(syncs(&mut segments), ((0, 1), vec![]));
        assert_eq!(syncs(&mut segments), ((0, 0), vec![]));
        write(&mut segments, 2);
        segments.close(&dir, 1, 0).unwrap();
        let dirs = vec![cell_dir(OPEN_SEGMENTS, CELL.id)];
        assert_eq!(syncs(&mut segments), ((0, 1), dirs));
        segments.append(BLOCK).unwrap();
        assert_eq!(syncs(&mut segments), ((0, 1), vec![]));
    }

    /// board 12887: filling many segments between commits keeps at most `FULL_OPEN_LIMIT` full
    /// segments' raw handles open (and zero log handles), and still reads, closes, frames, and
    /// syncs every filled segment cleanly.
    #[test]
    fn many_full_segments_bound_open_raw_and_log_handles() {
        const FILLED: usize = 8;
        let dir = MemDir::new();
        let mut segments = opened(&dir, 64);
        let mut filled_ids = Vec::new();
        for i in 0..FILLED {
            let number = segments.open_segment();
            filled_ids.push(number);
            let (raw, at) = segments.append(BLOCK).unwrap();
            raw.write_at(&[i as u8 + 1; BLOCK as usize], at).unwrap();
            segments.appended(number, at, BLOCK);
            segments.fill(&dir, 0).unwrap();
        }
        let open_full = segments
            .tracked
            .values()
            .filter(|s| matches!(s.phase, Phase::Full { raw: Some(_), .. }))
            .count();
        assert_eq!(open_full, FULL_OPEN_LIMIT);
        let open_full_logs = segments
            .tracked
            .values()
            .filter(|s| {
                matches!(s.phase, Phase::Full { .. })
                    && s.log.as_ref().is_some_and(|slot| matches!(slot.state, LogState::Open(_)))
            })
            .count();
        assert_eq!(open_full_logs, 0);
        // Every full segment — including those whose raw handle was dropped — is still readable.
        for (i, &number) in filled_ids.iter().enumerate() {
            let Source::Raw(raw) = segments.source(&dir, number).unwrap() else {
                panic!("{number:?} should read from raw");
            };
            let mut got = [0u8; BLOCK as usize];
            raw.read_at(&mut got, 0).unwrap();
            assert_eq!(got, [i as u8 + 1; BLOCK as usize]);
        }
        let closed = segments.close_full(1, 1);
        assert_eq!(closed.len(), FILLED);
        let mut syncs = Syncs::default();
        segments.take_syncs(&mut syncs);
        syncs.sync(&dir).unwrap();
        for unframed in closed {
            let framed = unframed.frame(&dir, Vec::new()).unwrap();
            assert_eq!(framed.parts.frame.data_len, BLOCK);
        }
    }

    /// When `Dir::link` returns `io::ErrorKind::Unsupported` (its default trait implementation),
    /// `frame_in_place` returns `Ok(None)` and `frame_segment` falls back to writing a copy. In
    /// the non-ephemeral path, `in_place == true` overwrote `packer` with
    /// `Packer::in_place(sectors)` (`Encryption::Sectors`) and left `packed` either empty
    /// (`sampled == true`) or holding AES-GCM ciphertext (`!sampled`), so the fallback writes
    /// zeros or mismatched bytes under an `Encryption::Sectors` tail, silently corrupting the
    /// framed segment.
    #[test]
    fn in_place_fallback_without_hard_links_must_not_corrupt_segment() {
        struct NoLinkDir(MemDir);

        impl Dir for NoLinkDir {
            type File = MemFile;
            fn create(&self, path: &str, data: bool) -> io::Result<Self::File> {
                self.0.create(path, data)
            }
            fn open(&self, path: &str, data: bool) -> io::Result<Self::File> {
                self.0.open(path, data)
            }
            fn remove(&self, path: &str) -> io::Result<()> {
                self.0.remove(path)
            }
            fn rename(&self, from: &str, to: &str) -> io::Result<()> {
                self.0.rename(from, to)
            }
            fn replace(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
                self.0.replace(path, bytes)
            }
            fn create_dir(&self, path: &str) -> io::Result<()> {
                self.0.create_dir(path)
            }
            fn list(&self, path: &str) -> io::Result<Vec<String>> {
                self.0.list(path)
            }
            fn sync_dir(&self, path: &str) -> io::Result<()> {
                self.0.sync_dir(path)
            }
            fn barrier(&self) -> io::Result<()> {
                self.0.barrier()
            }
        }

        let dir = MemDir::new();
        let (mut segments, keys) = encrypted_opened(&dir, [9; 32]);
        let noise = bytes_of(7, 2 * PART, false);
        let (number, file, at) = segments.reserve(noise.len() as u64).unwrap();
        file.write_at(&noise, at).unwrap();
        segments.held(number, (at, noise.len() as u64));
        let unframed = segments.close(&dir, 1, 0).unwrap();

        let no_link = NoLinkDir(dir);
        let framed = unframed.frame(&no_link, Vec::new()).unwrap();
        let object = read_whole(&*framed.file).unwrap();
        let decoded = extent_frame::data(&object, &keys.of(CELL.id))
            .expect("framed segment written via Dir::link Unsupported fallback must decode");
        assert_eq!(decoded, noise);
    }
}
