// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell's write-ahead log (doc-14, TASK-165.9): what the bucket doesn't
//! have yet of the cell, on local disk, and what recovering it from there takes.
//!
//! - **Its segments**, closed and not yet acknowledged in the bucket: each framed with its footer,
//!   `segments/<cell>/<n>`, the object it is to be in the bucket, and the extents its footer
//!   names stored on their own, `extents/<cell>/<sequence>`. They are framed in the order they
//!   closed, one after another, and made durable together, those framed meanwhile
//!   (`segments::make_durable`, TASK-310): a crash may leave any of those being made durable
//!   whole and any torn, a later one whole and an earlier one not; their raw files and logs stay
//!   until they are durable, and recovery checks each whose raw file or log is there (below).
//! - **Each segment's log** of the commits made in it, `logs/<cell>/<n>`, beside its raw data,
//!   `open-segments/<cell>/<n>`: a record of each commit's contents, as its footer will fold
//!   them (`extent_frame::segment::Contents`), each hashed, appended and synced by the flush that
//!   makes the commit durable, whether the segment is open, or closed since and being framed: a
//!   flush waits for no framing. cladefs: a flush that seals little puts the runs its commits
//!   sealed in their records, and syncs its logs alone, one sync, as a database's write-ahead log
//!   holds its pages; recovery writes them into the raw data again. Others put the CRC32C of each
//!   run in the records, and sync the data and append the records at once: recovery stops at the
//!   first record whose runs the raw data doesn't hold, as at a torn record, a commit whose record
//!   was made durable before its data was not durable ([`LogRecord`], TASK-301). A flush of
//!   commits that stored extents on their own, which no record checks, syncs their data first,
//!   as before. Its raw data and log go once it is
//!   framed and the commits it names are durable, its framed file their record then.
//! - **Its start**, `wal`: the cell's commit its first segment goes on from, which the cell
//!   writes, durably, before the segments it acknowledged leave it ([`StartFile`]): a segment a
//!   crash brings back, its removal not durable, whose last commit is the start's or before, is
//!   acknowledged, and goes again.
//!
//! Recovering it ([`recover`]) keeps each segment whose framed file is whole, and closes again
//! each whose framed file is not, left open, or its framing or its entry's sync stopped by a
//! crash, from its raw data and the records of its log that are whole, which are the commits made
//! durable, at least; cladefs: and, after the first segment not whole, each whose raw data and log
//! are still there, whole or not, as segments are made durable several at once (TASK-310), what
//! it keeps ending at a log refusing a record's runs, at a segment holding no durable commit, or at
//! a log not following the last commit kept (TASK-334); framed files left being made durable,
//! `framing-` ones, it removes: a footer
//! of their contents folded, as the segment's closing would have; one whose log holds none held no
//! durable commit, and goes. A log may lack its segment's last
//! commits, those not durable, as flushes append records in their commits' order: the next segment
//! holding commits then follows commits it lacks, which no later segment holds durable, and those
//! after it go, durably, before it is closed again. cladefs: closed again, it is framed once the
//! cell's keys are known, not by recovery, which holds none yet ([`Recovered::close`],
//! TASK-411.9). The cell's commits are numbered one after
//! another, and the segments a crash left torn are all of the last opening's, which numbered them
//! alike: one closed again is whole if the next segment holding commits holds the next commit first
//! (TASK-165.9's crash rounds, cutting openings, and its Shuttle tests, a crash bringing back a
//! segment's raw data without its log). The footers recovered are
//! stamped as they were, or provisionally for those closed again: opening the cell puts the log
//! after the cell's end by its commits (`bucket_cell::Wal::rebase`), and stamps them anew.

use crate::dir::{Dir, File, not_found, read_file};
use crate::framed::{read_frame, read_whole};
use crate::layout::{
    FORMAT, FRAMING, LOGS, OPEN_SEGMENTS, SEGMENTS, SegmentId, cell_dir, decode_with, extent_path,
    format_for_dir, frame_salted, list_numbers, log_path, open_segment_path, read_versioned,
    segment_path, versioned_as,
};
use crate::raw::{RawEncryption, SECTOR};
use crate::segments::{fold, footer_last, segment_footer};
use crate::untrusted::Cursor;
use anyhow::{Context as _, Error, ensure};
use extent_frame::segment::{CellId, Chain, Contents, Footer, epoch_of, writer_of};
use extent_frame::{KeyId, Salt};
use extent_keys::{MAC_LEN, SALT_LEN};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

/// The file of the WAL's start.
pub(crate) const START: &str = "wal";

/// The bytes of each of the start file's two slots: a record each, written whole or torn alone.
const SLOT: u64 = 4096;

/// A slot of the start file: the start, and the serial number of its writing, which the later
/// writing's exceeds.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
struct Slot {
    serial: u64,
    start: Option<u64>,
}

/// The whole slots of `bytes`, the start file's. A slot whole, of a version this build doesn't
/// read, is refused, never taken for one torn, which would leave the other's start (doc-28).
/// Rejects an exhausted `serial == u64::MAX` at the untrusted decode boundary (board 15309).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn slots(bytes: &[u8]) -> Result<Vec<Slot>, Error> {
    let mut slots = Vec::new();
    for slot in bytes.chunks(SLOT as usize) {
        let (whole, _) = decode_with(slot, 0, |_, payload| Some(payload.to_vec()));
        if let Some(payload) = whole.first() {
            let slot = read_versioned::<Slot>(payload)?;
            ensure!(slot.serial < u64::MAX, "WAL start slot serial exhausted");
            slots.push(slot);
        }
    }
    Ok(slots)
}

/// The WAL's start, kept durably in two slots of [`START`]: each writing writes the slot the latest
/// is not in, and syncs it, so that a writing a crash tears leaves the one before. Read, it is the
/// whole slot of the higher serial number; none, before the first writing. Opened for each
/// writing, which comes with an acknowledgement, rather than held open: a host serves hundreds
/// of cells, forks most of them, which acknowledge little.
pub(crate) struct StartFile {
    made: bool,
    serial: u64,
}

impl StartFile {
    /// The start file of the cell in `dir`, and the start it holds.
    pub fn read<D: Dir>(dir: &D) -> Result<(Self, Option<u64>), Error> {
        let file = match dir.open(START, false) {
            Ok(file) => file,
            Err(err) if not_found(&err) => return Ok((Self { made: false, serial: 0 }, None)),
            Err(err) => return Err(Error::new(err).context("opening the WAL's start")),
        };
        let bytes = read_file(&file, crate::MAX_START_BYTES).context("reading the WAL's start")?;
        let slots = slots(&bytes).context("reading the WAL's start")?;
        let latest = slots.into_iter().max_by_key(|slot| slot.serial);
        let (serial, start) = latest.map_or((0, None), |slot| (slot.serial, slot.start));
        Ok((Self { made: true, serial }, start))
    }

    /// Writes `start`, durably, in `dir`: the file made, and its entry made durable, first if it
    /// isn't there.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn write<D: Dir>(&mut self, dir: &D, start: Option<u64>) -> Result<(), Error> {
        let file = match self.made {
            true => dir.open(START, false).context("opening the WAL's start")?,
            false => {
                let file = dir.create(START, false).context("making the WAL's start")?;
                dir.sync_dir("")?;
                self.made = true;
                file
            }
        };
        // A test's: its disk full, as a write of the record fails then; or, `return(eio)`, failing
        // (board 5359).
        fail::fail_point!("wal::start", |arg: Option<String>| {
            let errno = if arg.as_deref() == Some("eio") { libc::EIO } else { libc::ENOSPC };
            Err(Error::new(std::io::Error::from_raw_os_error(errno))
                .context("writing the WAL's start"))
        });
        let serial = self.serial.checked_add(1).context("WAL start serial overflow")?;
        let record = frame_salted(&versioned_as(&Slot { serial, start }, format_for_dir(dir)?), 0);
        assert!(record.len() as u64 <= SLOT, "a start's record fits its slot");
        let offset = (serial & 1).checked_mul(SLOT).context("WAL start slot offset overflow")?;
        file.write_at(&record, offset).context("writing the WAL's start")?;
        crate::written::wrote(crate::written::Kind::Log, record.len());
        file.sync().context("syncing the WAL's start")?;
        self.serial = serial;
        Ok(())
    }
}

/// cladefs: the corpus's segment log (doc-28): segment 3's of cell `0x2f/7`, salted `0x5a1d`,
/// under the tests' DEK of the cell, a raw-file salt of `0x33`s, holding a record whose runs were
/// synced, then one holding them.
#[cfg(test)]
pub(crate) mod golden {
    use super::*;

    const SEGMENT: SegmentId = SegmentId { cell: 7, number: 3 };

    fn encryption() -> RawEncryption {
        let (dek, key) = bucket_cell::testing::encrypting(bucket_cell::layout::test_cell(7));
        RawEncryption::of(dek, key, Salt([0x33; SALT_LEN]))
    }

    pub(crate) fn log() -> Vec<u8> {
        let encryption = encryption();
        let mut log = log_header(0x5a1d, SEGMENT, &encryption);
        let contents = |epoch: u64, extent: u64| Contents {
            commits: vec![epoch << 20 | 2],
            extents: vec![(extent_device::ExtentId::new(7, extent), 0, 4096)],
            next_sequence: extent + 1,
            ..Contents::default()
        };
        let records = [
            LogRecord { contents: contents(1, 1), runs: Runs::Checked(vec![0xc0ffee]) },
            LogRecord { contents: contents(2, 2), runs: Runs::Held(Bytes(vec![0xab; 16])) },
        ];
        for record in &records {
            let end = log.len() as u64;
            log.extend(framed(record, end, 0x5a1d, &encryption));
        }
        log
    }

    /// `bytes`, the corpus's log, as this build reads it: its salt and records, as their `{:#?}`.
    pub(crate) fn log_said(bytes: &[u8]) -> Result<String, Error> {
        let salt = log_salt(bytes, SEGMENT).ok_or_else(|| anyhow::anyhow!("no header"))?;
        let records = LogRecord::decode(bytes, SEGMENT, Some(&encryption()))?;
        Ok(format!("salt {salt:#x}\n{records:#?}"))
    }

    /// The corpus's start file: its start written twice, 5, then 9.
    pub(crate) fn start() -> Vec<u8> {
        let dir = crate::MemDir::new();
        let (mut file, _) = StartFile::read(&dir).expect("no start yet");
        file.write(&dir, Some(5)).expect("writing a start");
        file.write(&dir, Some(9)).expect("writing a start");
        read_file(&dir.open(START, false).expect("the start file"), crate::MAX_START_BYTES)
            .expect("reading it")
    }

    /// `bytes`, a start file, as this build reads its slots, as their `{:#?}`.
    pub(crate) fn start_said(bytes: &[u8]) -> Result<String, Error> {
        slots(bytes).map(|slots| format!("{slots:#?}"))
    }

    /// The layout of a start file's slots' types and a log's records'.
    pub(crate) fn fingerprint() -> String {
        [<Slot as TypeFingerprint>::fingerprint(), <LogRecord as TypeFingerprint>::fingerprint()]
            .join("\n")
    }
}

/// cladefs: a commit's record in its segment's log: its contents, and what makes the runs its
/// extents were sealed in durable with it (TASK-301): the runs themselves, for a flush that seals
/// little, which then syncs its log alone, as a database's write-ahead log holds its pages; or the
/// CRC32C of each, which recovery checks against the segment's raw data, for one whose data it
/// syncs beside its records. cladefs: a record authentic and whole that doesn't decode as one is
/// refused, never read in another form (board 10062).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct LogRecord {
    pub contents: Contents,
    pub runs: Runs,
}

/// What a [`LogRecord`] holds of the runs its commit sealed, in the order its contents name them
/// (`Contents::runs`: cladefs: those of the commit it goes on with too, TASK-92.41).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) enum Runs {
    /// Nothing: its data was synced before it.
    Synced,
    /// The CRC32C of each.
    Checked(Vec<u32>),
    /// Their bytes, one after another.
    Held(Bytes),
}

/// cladefs: bytes, which bincode writes as a length and the bytes, not a sequence of each byte's
/// value, as it would a `Vec<u8>`: a record holding a commit's runs encodes as fast as it copies.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Bytes(pub Vec<u8>);

/// As bincode writes it: bytes, not a sequence.
impl TypeFingerprint for Bytes {
    fn fingerprint() -> String {
        "bytes".to_owned()
    }
}

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Bytes;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(bytes.to_vec()))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(bytes))
            }
        }
        deserializer.deserialize_byte_buf(Visitor)
    }
}

impl LogRecord {
    /// The record of `contents`, made in a segment whose raw data `raw` is: the runs it sealed
    /// read back, and held, if `hold`, or checksummed, reusing `scratch` across commits when
    /// `!hold` to avoid per-commit buffer allocation and zero-fill during CRC readback (board
    /// 15437).
    pub fn of_with_scratch<F: File>(
        contents: Contents,
        raw: &F,
        hold: bool,
        scratch: &mut Vec<u8>,
    ) -> Result<Self, Error> {
        if hold {
            let mut bytes = Vec::new();
            for &(extent, offset, len) in contents.runs() {
                let start = bytes.len();
                bytes.resize(start + len as usize, 0);
                raw.read_at(&mut bytes[start..], offset)
                    .with_context(|| format!("reading {extent:?}'s run back"))?;
            }
            return Ok(Self { contents, runs: Runs::Held(Bytes(bytes)) });
        }
        let mut crcs = Vec::with_capacity(contents.extents.len());
        for &(extent, offset, len) in contents.runs() {
            let len = len as usize;
            if scratch.len() < len {
                scratch.resize(len, 0);
            }
            raw.read_at(&mut scratch[..len], offset)
                .with_context(|| format!("reading {extent:?}'s run back"))?;
            crcs.push(extent_frame::crc(&scratch[..len]));
        }
        Ok(Self { contents, runs: Runs::Checked(crcs) })
    }

    /// The bytes of the runs `contents` names.
    pub fn run_bytes(contents: &Contents) -> u64 {
        contents.runs().fold(0u64, |acc, &(_, _, len)| acc.saturating_add(len))
    }

    /// Validates that a `Runs::Synced` record's runs all lie within `disk_len` (the raw file's
    /// original on-disk length before any earlier `Runs::Held` zero-fill resize). Checked across
    /// every complete record in a segment log before computing the recoverable prefix so an earlier
    /// refused `Runs::Checked` record cannot hide synced-data corruption and trigger WAL truncation
    /// (review 390 #2367/#2368, review 391 #2371).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn check_synced(&self, disk_len: usize) -> Result<(), Error> {
        if !matches!(self.runs, Runs::Synced) {
            return Ok(());
        }
        for &(_, offset, len) in self.contents.runs() {
            let end = offset
                .checked_add(len)
                .filter(|&end| end <= crate::MAX_RAW_SEGMENT_BYTES)
                .and_then(|end| usize::try_from(end).ok())
                .ok_or_else(|| {
                    anyhow::anyhow!("synced WAL record names a run past raw file length {disk_len}")
                })?;
            ensure!(
                end <= disk_len,
                "synced WAL run {offset}..{end} extends past on-disk raw file length {disk_len}"
            );
        }
        Ok(())
    }

    /// Makes `raw`, its segment's raw data, hold the runs it names, as its commit wrote them:
    /// those it holds, written into it; whether it does, those it checks, or those synced.
    /// Rejects any run whose end exceeds [`crate::MAX_RAW_SEGMENT_BYTES`] before resizing `raw`
    /// (board 15098). For `Runs::Synced`, validates every run against `disk_len` via
    /// [`Self::check_synced`] and returns a hard error on short data.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn restore(&self, raw: &mut Vec<u8>, disk_len: usize) -> Result<bool, Error> {
        if matches!(self.runs, Runs::Synced) {
            self.check_synced(disk_len)?;
            return Ok(true);
        }
        let Some(runs) = self
            .contents
            .runs()
            .map(|&(_, offset, len)| {
                let end = offset.checked_add(len)?;
                if end > crate::MAX_RAW_SEGMENT_BYTES {
                    return None;
                }
                Some(usize::try_from(offset).ok()?..usize::try_from(end).ok()?)
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(false);
        };
        match &self.runs {
            Runs::Synced => unreachable!("handled above"),
            Runs::Checked(crcs) => Ok(crcs.len() == runs.len()
                && runs.into_iter().zip(crcs).all(|(run, &crc)| {
                    raw.get(run).is_some_and(|run| extent_frame::crc(run) == crc)
                })),
            Runs::Held(Bytes(bytes)) => {
                let mut at = 0usize;
                for run in runs {
                    let Some(next_at) = at.checked_add(run.len()) else { return Ok(false) };
                    let Some(held) = bytes.get(at..next_at) else { return Ok(false) };
                    if raw.len() < run.end {
                        raw.resize(run.end, 0);
                    }
                    let Some(dst) = raw.get_mut(run) else { return Ok(false) };
                    dst.copy_from_slice(held);
                    at = next_at;
                }
                Ok(at == bytes.len())
            }
        }
    }

    /// The records of `bytes`, `segment`'s log, that are whole: those of any kind, after its
    /// header, salted as it says ([`LOG_MAGIC`]), as a log reused does, whose records from before
    /// are torn then; none if its header isn't `segment`'s ([`log_salt`]). cladefs: each followed
    /// by its MAC, which is checked if `encryption`, its encryption, is given: one not authentic
    /// fails it, naming it; read holding no key, as recovery reads, it is not checked (TASK-411.5).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(crate) fn decode(
        bytes: &[u8],
        segment: SegmentId,
        encryption: Option<&RawEncryption>,
    ) -> Result<Vec<Self>, Error> {
        Self::decode_to(bytes, segment, encryption).map(|(records, _)| records)
    }

    /// cladefs: the records of `bytes` as [`LogRecord::decode`] reads them, and where in it the
    /// last ends: what of it is whole (TASK-684).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn decode_to(
        bytes: &[u8],
        segment: SegmentId,
        encryption: Option<&RawEncryption>,
    ) -> Result<(Vec<Self>, usize), Error> {
        if let Some(found) = unsupported_log_magic(bytes) {
            anyhow::bail!(
                "{segment:?}'s log has unsupported format {found:?}, not {LOG_MAGIC:?}: refused"
            );
        }
        let Some(header) = LogHeader::of(bytes, segment) else { return Ok((Vec::new(), 0)) };
        let Ok(log_records_usize) = usize::try_from(LOG_RECORDS) else {
            return Ok((Vec::new(), 0));
        };
        let bytes = bytes.get(log_records_usize..).unwrap_or_default();
        let refused = std::cell::RefCell::new(None);
        let (records, end) = decode_with(bytes, header.salt, |at, payload| {
            let (payload, mac) = payload.split_at_checked(payload.len().checked_sub(MAC_LEN)?)?;
            let at = LOG_RECORDS.checked_add(at as u64)?;
            let mac = mac.try_into().expect("a MAC's bytes");
            if encryption.is_some_and(|encryption| !encryption.verify(at, payload, mac)) {
                refused.replace(Some((at, "is not authentic".to_owned())));
                return None;
            }
            // Hashed whole, and authentic where it is checked: a record of another form or of a
            // version this build doesn't read, never read as one, nor taken for the log's torn end
            // (board 10062, doc-28).
            match read_versioned::<Self>(payload) {
                Ok(record) => match record.contents.validate_sequences_and_totals() {
                    Ok(()) => Some(record),
                    Err(err) => {
                        refused.replace(Some((at, format!("has invalid contents: {err}"))));
                        None
                    }
                },
                Err(err) => {
                    refused.replace(Some((at, format!("is not a record this build reads: {err}"))));
                    None
                }
            }
        });
        match refused.into_inner() {
            Some((at, why)) => Err(anyhow::anyhow!("{segment:?}'s log: its record at {at} {why}")),
            None => {
                let total = log_records_usize
                    .checked_add(end)
                    .ok_or_else(|| anyhow::anyhow!("{segment:?}'s log: length overflows usize"))?;
                Ok((records, total))
            }
        }
    }
}

/// cladefs: what a segment's log starts with: its header, a block, its salt after this, then its
/// records, each salted with it, so that a log reused, a spare, holding records of another
/// segment's after them, reads as holding its own alone (TASK-301): a log made ahead of its records
/// is overwritten as it is appended to, a sync then syncing the records alone, not the log's size
/// and blocks too, a third of the time on a cloud disk. The header is synced before any record is
/// appended: a log whose new header a crash lost would read its old one's records. cladefs: after
/// the salt, the segment the log is of, the cell's then the number: a spare is renamed a log, and
/// was renamed a spare, neither rename durable until a flush syncs the directory of logs, so a
/// crash may keep it under its last segment's name, holding the new one's header and records, which
/// an opening took for the last one's commits (TASK-341, found by TASK-310's crash rounds, round
/// 81); a log whose header names another segment holds none of its own. cladefs: after those
/// fields, the DEK its segment's raw file is encrypted under and its log authenticated with, its
/// cell's and its generation, and the salt of their subkeys (`raw::RawEncryption`), then the
/// header's MAC, then an 8-byte rapidhash of the header fields and MAC so a member holding no key
/// detects a torn or corrupted header on reopen (board 6902); each record of it is followed by its
/// MAC, of its offset in the log and its bytes (TASK-411.5). Its records hold of the runs of its
/// commits what the raw file stores, encrypted. Every cell's are so (TASK-411.28): a log headed in
/// the clear, `FXLOG\0\0\x02` as before, or `FXLOG\0\0\x03` without the header hash, is refused.
/// cladefs: `FXLG`, then the cell directory's version (doc-28, board 10044), where logs of 16 and
/// 17 said `FXLOG\0\0\x04`; and each record says its version too, as a log may outlive the build
/// that headed it ([`crate::layout::versioned`]).
pub(crate) const fn log_magic_for(format: u32) -> [u8; 8] {
    let version = format.to_le_bytes();
    [b'F', b'X', b'L', b'G', version[0], version[1], version[2], version[3]]
}

pub(crate) const LOG_MAGIC: &[u8; 8] = &log_magic_for(FORMAT.current);

/// What a log of 18 on begins with, its version after it.
const LOG_KIND: &[u8; 4] = b"FXLG";

/// cladefs: whether `log` begins as a log of a format this build doesn't read does: an older
/// `FXLOG\0\0*`, or `FXLG` and a version outside [`FORMAT`]'s; its first bytes, if so. Refused
/// rather than treated as empty and deleted by recovery (board 6902, doc-28).
pub(crate) fn unsupported_log_magic(log: &[u8]) -> Option<[u8; 8]> {
    let (&magic, _) = log.split_first_chunk::<8>()?;
    let (kind, version) = magic.split_at(4);
    let refused = match kind == LOG_KIND {
        true => FORMAT.check(u32::from_le_bytes(version.try_into().unwrap())).is_err(),
        false => magic.starts_with(b"FXLOG\0\0"),
    };
    refused.then_some(magic)
}

/// cladefs: where a segment's log's records start, after its header.
pub(crate) const LOG_RECORDS: u64 = 4096;

/// cladefs: the bytes of a log's header's first fields ([`LOG_MAGIC`]).
const LOG_FIELDS: usize = LOG_MAGIC.len() + 3 * 8;

/// cladefs: the bytes of the header's keyless integrity hash (board 6902).
const LOG_HASH: usize = 8;

/// cladefs: the bytes of a log's header that say anything ([`LOG_MAGIC`]): what a reader of its
/// header reads.
pub(crate) const LOG_HEADER: usize = LOG_FIELDS + 8 + 4 + SALT_LEN + MAC_LEN + LOG_HASH;

/// cladefs: the bytes of a log's header its MAC is of: all before the MAC.
const LOG_SIGNED: usize = LOG_FIELDS + 8 + 4 + SALT_LEN;

/// cladefs: the bytes of a log's header its keyless integrity hash covers: all before the hash.
pub(crate) const LOG_HASHED: usize = LOG_HEADER - LOG_HASH;

/// cladefs: the header of `segment`'s log, its records salted with `salt`, MACed by `encryption`,
/// tagged with cell-directory version `format` (doc-28).
pub(crate) fn log_header_as(
    salt: u64,
    segment: SegmentId,
    encryption: &RawEncryption,
    format: u32,
) -> Vec<u8> {
    let mut header = vec![0; LOG_RECORDS as usize];
    let fields = [salt, segment.cell, segment.number].map(u64::to_le_bytes);
    header[..LOG_MAGIC.len()].copy_from_slice(&log_magic_for(format));
    header[LOG_MAGIC.len()..LOG_FIELDS].copy_from_slice(fields.as_flattened());
    let mut at = LOG_FIELDS;
    let key = (encryption.key.cell.to_le_bytes(), encryption.key.generation.to_le_bytes());
    for field in [&key.0[..], &key.1[..], &encryption.salt.0[..]] {
        header[at..at + field.len()].copy_from_slice(field);
        at += field.len();
    }
    let mac = encryption.mac(0, &header[..at]);
    header[at..at + MAC_LEN].copy_from_slice(&mac);
    at += MAC_LEN;
    let hash = rapidhash::rapidhash(&header[..at]);
    header[at..at + LOG_HASH].copy_from_slice(&hash.to_le_bytes());
    header
}

/// cladefs: the header of `segment`'s log at [`FORMAT`]'s current version (tests only: production
/// callers must use [`log_header_as`] with the directory's storage-gated format, doc-28).
#[cfg(test)]
pub(crate) fn log_header(salt: u64, segment: SegmentId, encryption: &RawEncryption) -> Vec<u8> {
    log_header_as(salt, segment, encryption, FORMAT.current)
}

/// cladefs: a segment's log's header, as its bytes say ([`LogHeader::of`]): the salt of its
/// records, and the DEK and salt of its encryption, with the bytes its MAC is of, and the MAC.
pub(crate) struct LogHeader {
    pub salt: u64,
    encrypted: (KeyId, Salt, [u8; MAC_LEN]),
    signed: Vec<u8>,
}

impl LogHeader {
    /// The header of `log`, `segment`'s log's bytes, if it has one, and it is `segment`'s.
    /// cladefs: the log's bytes, its host's disk's or a member's, untrusted: read through
    /// [`Cursor`], none of a log shorter than a header, whatever its first bytes (board 5436).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn of(log: &[u8], segment: SegmentId) -> Option<Self> {
        let (header, _) = log.split_first_chunk::<LOG_HEADER>()?;
        let mut fields = Cursor::new(header);
        if fields.array()? != *LOG_KIND || FORMAT.check(fields.u32()?).is_err() {
            return None;
        }
        let (salt, cell, number) = (fields.u64()?, fields.u64()?, fields.u64()?);
        if (SegmentId { cell, number }) != segment {
            return None;
        }
        let key = KeyId { cell: fields.u64()?, generation: fields.u32()? };
        let key_salt = Salt(fields.array()?);
        let mac = fields.array()?;
        let hash = fields.u64()?;
        let (hashed, _) = header.split_first_chunk::<LOG_HASHED>()?;
        if rapidhash::rapidhash(hashed) != hash {
            return None;
        }
        let (signed, _) = header.split_first_chunk::<LOG_SIGNED>()?;
        Some(Self { salt, encrypted: (key, key_salt, mac), signed: signed.to_vec() })
    }

    /// The encryption of `segment`'s raw file and log, as this, its log's header, says, under the
    /// DEK of `keys`' it names, the header's MAC checked: refused if `keys` hold no such DEK, or
    /// its MAC is not the header's.
    pub fn encryption(
        &self,
        segment: SegmentId,
        keys: &bucket_cell::keys::Ring,
    ) -> Result<Arc<RawEncryption>, Error> {
        let (key, salt, mac) = &self.encrypted;
        let keys = keys.of(segment.cell);
        let dek = extent_frame::Keys::dek(&keys, *key).ok_or_else(|| {
            anyhow::anyhow!(
                "{segment:?}'s raw file is encrypted under {key:?}, which the cell holds not"
            )
        })?;
        let encryption = RawEncryption::of(dek, *key, *salt);
        ensure!(
            encryption.verify(0, &self.signed, mac),
            "{segment:?}'s log: its header is not authentic"
        );
        Ok(Arc::new(encryption))
    }
}

/// cladefs: the salt of the records of `log`, `segment`'s log's bytes, as its header says, if it
/// has one, and it is `segment`'s.
pub(crate) fn log_salt(log: &[u8], segment: SegmentId) -> Option<u64> {
    LogHeader::of(log, segment).map(|header| header.salt)
}

/// cladefs: a salt for the records of a log of `segment`'s made in `lifetime`, a value of the
/// opening of the cell that made it ([`crate::segments::Segments::open`]): none another log
/// had, as a cell whose segments all left numbers its next from 0 again, its epoch past theirs;
/// and none 0, the salt of logs before they had headers.
pub(crate) fn new_salt(lifetime: u64, segment: SegmentId) -> u64 {
    let mut bytes = [0; 24];
    bytes[..8].copy_from_slice(&lifetime.to_le_bytes());
    bytes[8..16].copy_from_slice(&segment.cell.to_le_bytes());
    bytes[16..].copy_from_slice(&segment.number.to_le_bytes());
    rapidhash::rapidhash(&bytes) | 1
}

/// The log of the commits made in a segment ([`log_path`]), open, or closed since: where its next
/// record goes, which the flushes append, one at a time, in their commits' order.
pub(crate) struct SegmentLog<F> {
    file: Arc<F>,
    end: u64,
    salt: u64,
    /// cladefs: what MACs its records (TASK-411.5).
    encryption: Arc<RawEncryption>,
    /// Cell-directory format version stamped on appended records (doc-28).
    format: u32,
}

impl<F: File> SegmentLog<F> {
    /// A segment's log, `file`, holding no records yet, after its header ([`log_header_as`]), made
    /// or reused with it, its records salted with `salt`, MACed by `encryption`, and tagged with
    /// cell-directory version `format`.
    pub fn new_with_format(
        file: Arc<F>,
        salt: u64,
        encryption: Arc<RawEncryption>,
        format: u32,
    ) -> Self {
        Self { file, end: LOG_RECORDS, salt, encryption, format }
    }

    /// The current byte offset where the next record will be appended.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Restores the append offset after a failed flush so the next retry overwrites from `end`
    /// (board 15015).
    pub fn rewind(&mut self, end: u64) {
        self.end = end;
    }

    /// Appends `records` after those before, encoded, salted ([`crate::layout::frame_salted`]),
    /// and syncs them. cladefs: keeping the log's pages in the host's page cache, as the open
    /// segment's raw file keeps its (TASK-301): a log is appended to and synced again and again,
    /// and its next record's append would read its last page back from the disk first. cladefs:
    /// each followed by its MAC ([`LOG_MAGIC`]). Leaves `self.end` unchanged if writing or
    /// syncing fails so a retry rewrites from the same offset (board 15015).
    pub fn append<'a>(
        &mut self,
        records: impl IntoIterator<Item = &'a LogRecord>,
    ) -> Result<(), Error> {
        let mut at = self.end;
        let mut batch = Vec::new();
        for record in records {
            let framed = framed_as(record, at, self.salt, &self.encryption, self.format);
            batch.extend_from_slice(&framed);
            at += framed.len() as u64;
        }
        if !batch.is_empty() {
            // Write all framed records of the flush batch in a single `write_at` so unbuffered
            // `O_DIRECT` log files avoid per-record tail-block read/write/truncate syscalls
            // (board 15437).
            self.file.write_at(&batch, self.end)?;
            crate::written::wrote(crate::written::Kind::Log, batch.len());
            self.file.sync()?;
            self.end = at;
        }
        Ok(())
    }

    /// Peer WAL variant of [`Self::append`]: writes salted, MAC-authenticated `Runs::Held` records
    /// into the local segment log file **without** calling `fdatasync` (durability comes from the
    /// backup peer's NVMe copy), returning `(optional_4k_log_header, per_record_framed_bytes)`.
    pub fn append_no_sync<'a>(
        &mut self,
        segment: SegmentId,
        records: impl IntoIterator<Item = &'a LogRecord>,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), Error> {
        let start = self.end;
        let mut at = start;
        let mut batch = Vec::new();
        let mut each = Vec::new();
        for record in records {
            let framed = framed_as(record, at, self.salt, &self.encryption, self.format);
            batch.extend_from_slice(&framed);
            at += framed.len() as u64;
            each.push(framed);
        }
        if !batch.is_empty() {
            self.file.write_at(&batch, start)?;
            crate::written::wrote(crate::written::Kind::Log, batch.len());
            self.end = at;
        }
        let header = if start == LOG_RECORDS && !each.is_empty() {
            log_header_as(self.salt, segment, &self.encryption, self.format)
        } else {
            Vec::new()
        };
        Ok((header, each))
    }
}

/// `record` as a log holds it at `at`: encoded at cell-directory version `format`, MACed at `at`
/// by `encryption` (TASK-411.5), and framed, salted with `salt` ([`LOG_MAGIC`]).
pub(crate) fn framed_as(
    record: &LogRecord,
    at: u64,
    salt: u64,
    encryption: &RawEncryption,
    format: u32,
) -> Vec<u8> {
    let mut payload = versioned_as(record, format);
    let mac = encryption.mac(at, &payload);
    payload.extend_from_slice(&mac);
    frame_salted(&payload, salt)
}

/// `record` framed at [`FORMAT`]'s current version (tests only).
#[cfg(test)]
pub(crate) fn framed(
    record: &LogRecord,
    at: u64,
    salt: u64,
    encryption: &RawEncryption,
) -> Vec<u8> {
    framed_as(record, at, salt, encryption, FORMAT.current)
}

/// A cell's WAL as its directory holds it, recovered ([`recover`]): its start; its segments,
/// footers by their numbers, in order; and the number of the next segment, past every one the
/// directory held. cladefs: of those, the ones closed again, not yet framed, by their numbers, with
/// the records of their logs their footers fold, their raw files and logs still there: framed once
/// the cell's keys are known ([`Recovered::close`], TASK-411.9).
pub(crate) struct Recovered {
    pub start: Option<u64>,
    pub start_file: StartFile,
    pub segments: Vec<(Footer, u64)>,
    pub next: u64,
    pub closing: BTreeMap<u64, Vec<Contents>>,
}

impl Recovered {
    /// cladefs: frames the segments recovery closed again ([`Recovered::closing`]), in `dir`, of
    /// `cell`, holding `keys`, the cell's: encrypted under its cell's newest DEK, or as in-place
    /// `Encryption::Sectors` if `sectors` (for ephemeral cells, board 6905); each from its raw
    /// data and its log's records read again, which must still be those recovery kept, with the
    /// footer recovery folded them into, and synced; then the directory of framed files synced, and
    /// their raw files and logs removed, as the commits they hold are durable in the framed files
    /// then. Recovery frames nothing itself: it holds no key yet, and a sealed cell's segment
    /// framed in the clear and resealed later left its data on the host's disk in the clear
    /// Authenticates every recovered segment (both unframed raw/log segments in `self.closing` AND
    /// whole framed segments) strictly in memory under `keys` without mutating or syncing any local
    /// files, returning each segment's verified data length (including bytes restored from
    /// `Runs::Held`; board 16190, review 724 #4454/#4460, review 730 #4471).
    pub fn verify_read_only<D: Dir>(
        &self,
        dir: &D,
        cell: CellId,
        keys: &bucket_cell::keys::Ring,
    ) -> Result<BTreeMap<u64, u64>, Error> {
        let mut sizes = BTreeMap::new();
        for (footer, number) in &self.segments {
            let segment = SegmentId { cell: cell.id, number: *number };
            if let Some(kept) = self.closing.get(number) {
                let Logged { records, data, encryption, .. } =
                    log_records(dir, segment, Some(keys))?;
                ensure!(
                    records.get(..kept.len()) == Some(&kept[..]),
                    "{segment:?}'s log changed since its recovery"
                );
                let end = footer.contents.runs().try_fold(0u64, |max_end, &(_, offset, len)| {
                    let run_end = offset
                        .checked_add(len)
                        .context("recovered segment run offset + len overflows u64")?;
                    Ok::<u64, Error>(max_end.max(run_end))
                })?;
                ensure!(
                    end <= data.len() as u64,
                    "{segment:?}'s runs end at {end}, past raw file length {}",
                    data.len()
                );
                footer
                    .validate_runs_within(end)
                    .with_context(|| format!("{segment:?}'s footer"))?;
                let _encryption = encryption.with_context(|| format!("{segment:?} has no log"))?;
                ensure!(
                    end.is_multiple_of(SECTOR),
                    "{segment:?}'s runs end at {end}, inside a sector"
                );
                sizes.insert(*number, end);
            } else {
                // Authenticate the whole framed segment's trailer, table, and footer MAC under
                // `keys.of(cell.id)` before trusting its keyless pass-1 footer (review 730 #4471).
                let path = segment_path(segment);
                let file = dir.open(&path, true).with_context(|| format!("segment {path}"))?;
                let Some((parts, raw_footer)) = read_frame(&file, &keys.of(cell.id))? else {
                    anyhow::bail!("{path} is not a whole authenticated framed file");
                };
                let authenticated = segment_footer(&raw_footer).with_context(|| path.clone())?;
                ensure!(
                    authenticated.as_ref() == Some(footer),
                    "{path}'s authenticated footer does not match recovered footer"
                );
                footer.validate_runs_within(parts.frame.data_len).with_context(|| path.clone())?;
                sizes.insert(*number, parts.frame.data_len);
            }
        }
        Ok(sizes)
    }

    /// Frames every segment recovered without a whole framed file, under `keys`, the cell's, and
    /// removes its raw file and log, durably: called once the cell's keys are known, before its
    /// open cell is made, as its segments are read only framed, and its recovery leaves them raw
    /// meanwhile, and for good if the host died between (TASK-411.9). A crash before leaves the raw
    /// files and logs, which the next recovery closes again alike. cladefs: an encrypted cell's raw
    /// data is decrypted first, under the DEK and salt its log's header names, which the header's
    /// MAC and each record's must be authentic under, as recovery read them holding no key
    /// (TASK-411.5).
    pub fn close<D: Dir>(
        &mut self,
        dir: &D,
        cell: CellId,
        keys: &bucket_cell::keys::Ring,
        sectors: bool,
        bucket_ratchet: Option<&formats::Ratchet>,
    ) -> Result<(), Error> {
        if self.closing.is_empty() {
            return Ok(());
        }
        let encrypting = keys.try_encrypting()?;
        for (footer, number) in &self.segments {
            let Some(kept) = self.closing.get(number) else { continue };
            let segment = SegmentId { cell: cell.id, number: *number };
            let Logged { records, mut data, encryption, .. } =
                log_records(dir, segment, Some(keys))?;
            ensure!(
                records.get(..kept.len()) == Some(&kept[..]),
                "{segment:?}'s log changed since its recovery"
            );
            // cladefs: to the end of its last run: past it, nothing the records name, as a framing
            // in place cut short leaves the raw file with its tail, torn (TASK-310). Refuse any
            // footer run extending past the raw file before framing and deleting the raw/log files
            // (review 388 #2345).
            let end = footer.contents.runs().try_fold(0u64, |max_end, &(_, offset, len)| {
                let run_end = offset
                    .checked_add(len)
                    .context("recovered segment run offset + len overflows u64")?;
                Ok::<u64, Error>(max_end.max(run_end))
            })?;
            ensure!(
                end <= data.len() as u64,
                "{segment:?}'s runs end at {end}, past raw file length {}",
                data.len()
            );
            let end = usize::try_from(end).context("recovered segment length overflows usize")?;
            data.truncate(end);
            footer
                .validate_runs_within(data.len() as u64)
                .with_context(|| format!("{segment:?}'s footer"))?;
            // cladefs: its runs are whole sectors (TASK-411.5, TASK-411.8).
            let encryption = encryption.with_context(|| format!("{segment:?} has no log"))?;
            ensure!(
                (data.len() as u64).is_multiple_of(SECTOR),
                "{segment:?}'s runs end at {}, inside a sector",
                data.len()
            );
            let path = segment_path(segment);
            remove(dir, &path)?;
            let file = dir.create(&path, true)?;
            let storage = crate::layout::storage_for(|| dir.host(), bucket_ratchet);
            let encoded_footer = bucket_cell::layout::encode_segment_footer_as(
                &footer,
                bucket_cell::layout::format_for_storage(storage)?,
            );
            if sectors {
                let mut packer = extent_frame::Packer::in_place(encryption.sectors().clone());
                let raw_parts =
                    data.chunks(extent_frame::PART as usize).enumerate().map(|(index, chunk)| {
                        extent_frame::RawPart::of(index as u64, chunk, encryption.sectors())
                    });
                packer.push_raw_parts(raw_parts);
                let tail = packer.finish(&encoded_footer);
                if !data.is_empty() {
                    file.write_at(&data, 0)?;
                }
                file.write_at(&tail, data.len() as u64)?;
                crate::written::wrote(crate::written::Kind::Framed, data.len() + tail.len());
            } else {
                encryption.decrypt(0, &mut data);
                let framed =
                    extent_frame::framed(&data, &encoded_footer, (&encrypting.0, encrypting.1));
                file.write_at(&framed, 0)?;
                crate::written::wrote(crate::written::Kind::Framed, framed.len());
            }
            file.sync()?;
        }
        dir.sync_dir(&cell_dir(SEGMENTS, cell.id))?;
        dir.barrier()?;
        for number in std::mem::take(&mut self.closing).into_keys() {
            let segment = SegmentId { cell: cell.id, number };
            remove(dir, &open_segment_path(segment))?;
            remove(dir, &log_path(segment))?;
        }
        Ok(())
    }

    /// cladefs: drops what it holds of the segments closed again, not yet framed: their raw files
    /// and logs, durably, so that no recovery closes them again (`Recovering::drop_wal`).
    pub fn drop_closing<D: Dir>(&mut self, dir: &D, cell: CellId) -> Result<(), Error> {
        if self.closing.is_empty() {
            return Ok(());
        }
        for number in std::mem::take(&mut self.closing).into_keys() {
            let segment = SegmentId { cell: cell.id, number };
            remove(dir, &open_segment_path(segment))?;
            remove(dir, &log_path(segment))?;
        }
        for kind in [OPEN_SEGMENTS, LOGS] {
            dir.sync_dir(&cell_dir(kind, cell.id))?;
        }
        Ok(())
    }
}

/// Recovers the WAL of `cell` in `dir` (see the module's docs): each segment whose framed file
/// is whole, in order, and each whose framed file is not that its log closes again, holding
/// commits, to the last durable commit; and nothing else of segments: raw data, logs and framed
/// files torn, closed again or holding nothing durable, go. For an ephemeral cell, `ephemeral`
/// holds `Some(through)`, the last segment covered by its local checkpoint: segments `<= through`
/// stay in `segments/` untouched by WAL recovery, and acknowledged segments are kept locally.
pub(crate) fn recover<D: Dir>(
    dir: &D,
    cell: CellId,
    ephemeral: Option<Option<u64>>,
) -> Result<Recovered, Error> {
    recover_mode(dir, cell, ephemeral, None)
}

/// Like [`recover`], inspecting the local WAL strictly read-only without removing interrupted
/// framing files, unlinking raw/log/segment files, or syncing directories, and authenticating
/// every whole framed footer and raw/log record under `keys` BEFORE selecting or discarding
/// acknowledged segments (board 16190, review 719 #4428, board 16456 / review 732 #4479).
pub(crate) fn recover_read_only<D: Dir>(
    dir: &D,
    cell: CellId,
    ephemeral: Option<Option<u64>>,
    keys: &bucket_cell::keys::Ring,
) -> Result<Recovered, Error> {
    recover_mode(dir, cell, ephemeral, Some(keys))
}

fn recover_mode<D: Dir>(
    dir: &D,
    cell: CellId,
    ephemeral: Option<Option<u64>>,
    read_only_keys: Option<&bucket_cell::keys::Ring>,
) -> Result<Recovered, Error> {
    let read_only = read_only_keys.is_some();
    bucket_cell::buggify::probe("wal_recover");
    let (start_file, start) = StartFile::read(dir)?;
    let listed = |kind| -> Result<BTreeSet<u64>, Error> {
        Ok(list_numbers(dir, &cell_dir(kind, cell.id))?.into_iter().collect())
    };
    // cladefs: framed files a crash stopped being made durable, named their own: their segments are
    // closed again from their raw files and logs, which stay until they are (TASK-310).
    if !read_only {
        for name in dir.list(&cell_dir(SEGMENTS, cell.id))? {
            if name.starts_with(FRAMING) {
                bucket_cell::buggify::probe("wal_recover_unframed");
                remove(dir, &format!("{}/{name}", cell_dir(SEGMENTS, cell.id)))?;
            }
        }
    }
    let (framed, raw, logs) = (listed(SEGMENTS)?, listed(OPEN_SEGMENTS)?, listed(LOGS)?);
    let covered = |number: u64| ephemeral.flatten().is_some_and(|through| number <= through);
    let numbers: BTreeSet<u64> =
        framed.iter().chain(&raw).chain(&logs).copied().filter(|&n| !covered(n)).collect();
    let left = |number| raw.contains(&number) || logs.contains(&number);
    // cladefs: the logs that are their segments' own, their headers naming them: one renamed a
    // spare and taken as another segment's log, which a crash brought back under its old name,
    // holds none of its segment's records, and says nothing of whether its segment was made
    // durable: a segment the start acknowledged, its files' removal undone, its log a spare taken
    // since, read as one past the start whose raw file and log are both there, broke the run of
    // segments framed whole, those after it closed again from their raw files and logs, which they
    // hold no more, their commits lost (TASK-369, the Shuttle rounds, with the next segment's log
    // prepared from a spare as soon as it opens).
    let mut own = BTreeSet::new();
    for &number in &logs {
        if own_log(dir, SegmentId { cell: cell.id, number })? {
            own.insert(number);
        }
    }
    // What a segment holds is in its framed file, durably, or nothing durable is: its raw data and
    // log go.
    let settled = |number| -> Result<(), Error> {
        if !read_only && left(number) {
            let segment = SegmentId { cell: cell.id, number };
            dir.sync_dir(&cell_dir(SEGMENTS, cell.id))?;
            dir.barrier()?;
            remove(dir, &open_segment_path(segment))?;
            remove(dir, &log_path(segment))?;
        }
        Ok(())
    };
    // A log's commits the start acknowledged are the bucket's: its framed file left, its raw data
    // and log a crash brought back, it holds nothing of the log's. cladefs: a commit's record going
    // on with it past the segment, the commit's (TASK-92.41).
    let after_start = |records: &[Contents]| {
        let last = records.iter().rev().find_map(last_commit);
        last.is_some_and(|last| start.is_none_or(|start| epoch_of(last) > epoch_of(start)))
    };
    // A segment holding nothing goes, its framed file's removal durable before its raw data's and
    // log's, as its framing was before they went: a framed file a crash kept without them, which
    // the next recovery takes as framed whole, unchecked, is whole (TASK-318).
    let gone = |number| -> Result<(), Error> {
        if read_only {
            return Ok(());
        }
        let segment = SegmentId { cell: cell.id, number };
        remove(dir, &segment_path(segment))?;
        if framed.contains(&number) && left(number) {
            dir.sync_dir(&cell_dir(SEGMENTS, cell.id))?;
            dir.barrier()?;
        }
        remove(dir, &open_segment_path(segment))?;
        remove(dir, &log_path(segment))
    };
    // What each segment holds, in order. cladefs: its framed file, whole, only while every segment
    // before it is framed whole, or holds only commits the start acknowledged; after the first that
    // isn't, each whose raw file and log are both still there is closed again from them, as a
    // torn one is (TASK-310). Segments are made durable several at once, a later one's framed file
    // whole while an earlier one's is not, its commits not durable then, which its log lacks: the
    // later footer, its record of commits after those, or of the rest of a commit spanning both,
    // read whole, would hold the cell past what the earlier one lost (TASK-310's crash rounds).
    // Their logs hold every commit a flush made durable, which is all a crash must keep. One whose
    // log is gone, or its raw file, was durable, its commits too, as they go only then: its
    // making durable made their entries durable before its framed file's
    // (`Segments::unsynced_entries`).
    let mut found = Vec::new();
    let mut broken = false;
    // cladefs: the segments whose logs hold a record whose runs their raw data doesn't hold: its
    // commit's data not durable, the commit isn't, nor those after it (`log_records`); and those
    // which end what is durable so, holding nothing durable, their framed file not whole, nor any
    // record: one whose raw file or log is there, past the segments the start acknowledged, made
    // as the next commits' flushes would have synced its entries, which no durable commit's did
    // (TASK-334). A segment the start acknowledged, its files' removal undone, comes before those
    // past it.
    let mut refusing = BTreeSet::new();
    let mut ending = BTreeSet::new();
    let mut past_start = start.is_none();
    // cladefs: whether the start acknowledged a segment's commits, its whole.
    let acknowledged =
        |footer: &Footer| start.is_some_and(|start| footer_last(footer) <= epoch_of(start));
    for number in numbers {
        let segment = SegmentId { cell: cell.id, number };
        let again = broken && raw.contains(&number) && own.contains(&number);
        let mut footer = match framed.contains(&number) && !again {
            true => whole_footer(dir, segment, left(number), read_only_keys)?,
            false => None,
        };
        let records = match (&footer, raw.contains(&number)) {
            (None, true) => {
                let Logged { records, refused, .. } = log_records(dir, segment, read_only_keys)?;
                if refused {
                    refusing.insert(number);
                }
                records
            }
            // Defense-in-depth (board 19208): an acknowledged framed segment (`<= start`) can
            // never belong to the same generation as a segment log holding commits past `start`.
            // If a crash on an older binary resurrected an unsynced-unlinked acknowledged
            // `segments/<n>` beside a reused segment `<n>`'s `open-segments/<n>` + `logs/<n>`,
            // prefer the newer log over the stale framed file instead of discarding durable
            // commits.
            (Some(found_footer), true) if acknowledged(found_footer) && own.contains(&number) => {
                let Logged { records, refused, .. } = log_records(dir, segment, read_only_keys)?;
                if after_start(&records) {
                    footer = None;
                    if refused {
                        refusing.insert(number);
                    }
                    records
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        // Not whole, and not one the start acknowledged, whose removal a crash undid: one whose
        // raw file or log is gone was durable, as they go only then.
        let lost = raw.contains(&number) && own.contains(&number);
        broken |= footer.is_none() && lost && (records.is_empty() || after_start(&records));
        let holds_nothing = past_start && records.is_empty();
        if footer.is_none() && left(number) && (refusing.contains(&number) || holds_nothing) {
            ending.insert(number);
        }
        past_start |= after_start(&records)
            || footer.as_ref().is_some_and(|footer| {
                start.is_none_or(|start| footer_last(footer) > epoch_of(start))
            });
        found.push(match footer {
            Some(footer) => (number, Found::Whole(footer)),
            None if after_start(&records) => (number, Found::Torn(records)),
            None => (number, Found::Nothing),
        });
    }
    // cladefs: whether the commit the segment found at `at` goes on with past it, `commit`, ends:
    // the segments after it, one after another, each going on with it, to one ending it
    // (TASK-92.41). A flush appends a commit's records to its segments' logs in their order, the
    // one ending it last, but checks of their runs against the raw data may stop at any of them.
    let ended = |at: usize, commit: u64| -> bool {
        let mut number = found[at].0;
        for (next, found) in &found[at + 1..] {
            if *next != number + 1 {
                return false;
            }
            number = *next;
            match found.goes_on(commit) {
                Some(true) => return true,
                Some(false) => {}
                None => return false,
            }
        }
        false
    };
    // Each segment, in order: whole, framed; or, its framed file not whole, closed again from its
    // log, which holds the records of the commits made in it that a flush made durable, at least;
    // or holding no durable commit, its files going. One closed again whose log lacks its last
    // commits, the next segment holding commits not following its last, is the last: those after it
    // go, durably, first (see the module's docs). cladefs: and one going on with a commit that no
    // segment after it ends is the last, closed again without it, from its raw data and log, which
    // stay until the commit is durable: the commit is not.
    let mut segments: Vec<(Footer, u64)> = Vec::new();
    let mut closing = BTreeMap::new();
    // cladefs: the segments kept framed whole, whose raw files and logs go once what is kept is
    // known (below), as one may yet be closed again from them (board 16487).
    let mut framed_whole = Vec::new();
    for (at, (number, found_here)) in found.iter().enumerate() {
        let number = *number;
        let segment = SegmentId { cell: cell.id, number };
        let continues = |record: &Contents| record.continued.is_some();
        // cladefs: those from `from` on go, durably, before any is closed again: those after it
        // first, then it, whose files say why they go, a log refusing a record or a commit past
        // the last kept, which a crash between its files' removals and theirs would leave gone,
        // and theirs kept (TASK-334's opening rounds).
        let cut = |from: usize| -> Result<(), Error> {
            if read_only {
                return Ok(());
            }
            let synced = || -> Result<(), Error> {
                for kind in [SEGMENTS, OPEN_SEGMENTS, LOGS] {
                    dir.sync_dir(&cell_dir(kind, cell.id))?;
                }
                dir.barrier().map_err(Error::from)
            };
            for (number, _) in found[from + 1..].iter().rev() {
                gone(*number)?;
            }
            synced()?;
            gone(found[from].0)?;
            synced()
        };
        let (mut records, unended) = match found_here {
            // One the start acknowledged, whose files' removal a crash undid, goes below: its
            // commit is the bucket's, whole, whatever is left of the segments after it.
            Found::Whole(footer) => match &footer.contents.continued {
                Some(continued) if !acknowledged(footer) && !ended(at, continued.commit) => {
                    (log_records(dir, segment, read_only_keys)?.records, true)
                }
                _ => {
                    framed_whole.push(number);
                    segments.push((footer.clone(), number));
                    continue;
                }
            },
            // cladefs: one whose log refused a record, or holds none, its raw file and log there,
            // holds the first commit not durable, if any: it and those after go (TASK-334): a
            // commit spanning it and the next, its record in the next's log whole, its runs there
            // durable, its record here lost or refused, read whole, would be read without them.
            Found::Nothing if ending.contains(&number) => {
                cut(at)?;
                break;
            }
            Found::Nothing => {
                gone(number)?;
                continue;
            }
            Found::Torn(records) => {
                // cladefs: its log goes on from the last commit kept, the start's or a segment's,
                // or it and those after go, durably: a flush appends its commits' records to the
                // logs of their segments at once, and a crash may keep a later commit's record, in
                // this one's log, and lose an earlier one's, in the log of a segment before, which
                // went, holding nothing durable (TASK-334, found by TASK-310's Shuttle crash
                // rounds).
                let kept = segments.last().map(|(footer, _)| footer_last(footer));
                let kept = kept.max(start.map(epoch_of));
                if let (Some(first), Some(kept)) = (first_epoch(records), kept)
                    && first > kept + 1
                {
                    cut(at)?;
                    break;
                }
                let continued = records.last().and_then(|record| record.continued.as_ref());
                let unended = continued.is_some_and(|continued| !ended(at, continued.commit));
                (records.clone(), unended)
            }
        };
        let goes_on = !unended && records.last().is_some_and(continues);
        if unended && records.last().is_some_and(continues) {
            records.pop();
        }
        let last = records.iter().rev().find_map(|record| record.commits.last()).copied();
        let next = found[at + 1..].iter().find_map(|(_, found)| found.first_commit());
        let follows = next.is_some_and(|next| last.is_some_and(|last| next == epoch_of(last) + 1));
        // cladefs: and not if its log refused a record, its commit not durable (TASK-334).
        let whole = !refusing.contains(&number) && (goes_on || (!unended && follows));
        if !whole && at + 1 < found.len() {
            cut(at + 1)?;
        }
        if !after_start(&records) {
            gone(number)?;
            break;
        }
        if !read_only && framed.contains(&number) {
            remove(dir, &segment_path(segment))?;
        }
        // cladefs: framed once the cell's keys are known, its raw file and log kept until then
        // (`Recovered::close`, TASK-411.9).
        let previous = segments.last().map(|(footer, _)| footer);
        segments.push((closed_again(cell, previous, &records)?, number));
        closing.insert(number, records);
        if !whole {
            break;
        }
    }
    // cladefs: and what is kept ends inside no commit, which an opening refuses: the last kept
    // going on with a commit whose ending segment went, after it went on with another no segment
    // ends and its log held nothing to close it again from, is closed again without it, from its
    // own log, or goes, and so on back (board 16487). A cache-only directory's (a fast WAL cell's,
    // doc-29) logs hold no record: a segment framed whole ending one commit and going on with the
    // next, the next's segment lost, went, and the one before it, going on with the first, was
    // kept, its raw file and log gone already.
    while let Some((footer, number)) = segments.last()
        && footer.contents.continued.is_some()
        && !acknowledged(footer)
    {
        let number = *number;
        let segment = SegmentId { cell: cell.id, number };
        // Its log's records hold only with its raw data, as those of a segment found (above): a
        // crash may keep a cache-only directory's log, its raw file's removal kept too.
        let mut records = match closing.remove(&number) {
            Some(records) => records,
            None if raw.contains(&number) => log_records(dir, segment, None)?.records,
            None => Vec::new(),
        };
        if records.last().is_some_and(|record| record.continued.is_some()) {
            records.pop();
        }
        segments.pop();
        if !after_start(&records) {
            gone(number)?;
            continue;
        }
        if !read_only && framed.contains(&number) {
            remove(dir, &segment_path(segment))?;
        }
        let previous = segments.last().map(|(footer, _)| footer);
        segments.push((closed_again(cell, previous, &records)?, number));
        closing.insert(number, records);
    }
    for number in framed_whole {
        if !closing.contains_key(&number) && segments.iter().any(|&(_, kept)| kept == number) {
            settled(number)?;
        }
    }
    // Those acknowledged by the start, whose files' removal a crash undid, are the bucket's: they
    // go again. For an ephemeral cell, segments live locally until all their extents are freed.
    let (gone, segments): (Vec<_>, Vec<_>) =
        segments.into_iter().partition(|(footer, _)| acknowledged(footer));
    if !read_only && ephemeral.is_none() {
        for (footer, number) in gone {
            remove(dir, &segment_path(SegmentId { cell: cell.id, number }))?;
            for extent in footer.own_extents() {
                remove(dir, &extent_path(extent))?;
            }
        }
    }
    let after_files = match framed.iter().chain(&raw).chain(&logs).max() {
        Some(&last) => last
            .checked_add(1)
            .with_context(|| format!("cell {cell} segment number {last} overflows u64"))?,
        None => 0,
    };
    let after_through = match ephemeral.flatten() {
        Some(through) => through.checked_add(1).with_context(|| {
            format!("ephemeral cell {cell} checkpoint through {through} overflows u64")
        })?,
        None => 0,
    };
    let next = after_files.max(after_through);
    Ok(Recovered { start, start_file, segments, next, closing })
}

/// The footer of `segment`'s framed file, if it is whole: checked whole, data and all, if `left`,
/// its raw data and log still there, as its framing may have stopped part way; else whole, its
/// framing having made it durable before they went, or not whole, a crash cutting short its
/// removal, as holding nothing durable, after its raw data and log went (TASK-165.9). Synced, if
/// checked.
fn whole_footer<D: Dir>(
    dir: &D,
    segment: SegmentId,
    left: bool,
    read_only_keys: Option<&bucket_cell::keys::Ring>,
) -> Result<Option<Footer>, Error> {
    let path = segment_path(segment);
    let file = dir.open(&path, true)?;
    let footer = match read_only_keys {
        Some(ring) => {
            // Read-only inspection authenticates every structurally valid framed segment under
            // the cell's key ring BEFORE `recover_mode` classifies it as `acknowledged(footer)`
            // or discards it (board 16456, review 732 #4479).
            match read_frame(&file, &ring.of(segment.cell))? {
                Some((parts, footer)) => {
                    let footer = segment_footer(&footer).with_context(|| path.clone())?;
                    if let Some(footer) = &footer {
                        footer
                            .validate_runs_within(parts.frame.data_len)
                            .with_context(|| path.clone())?;
                    }
                    footer
                }
                None => {
                    if read_frame(&file, &extent_frame::NoKeys)?.is_some() {
                        anyhow::bail!("{path} failed authenticated frame verification");
                    }
                    None
                }
            }
        }
        None => match read_frame(&file, &extent_frame::NoKeys)? {
            // cladefs: a footer that passed its check but doesn't decode, another build's or a
            // bug's, fails the recovery: taken for none, its segment's commits would be taken for
            // lost.
            Some((parts, footer)) => {
                let footer = segment_footer(&footer).with_context(|| path.clone())?;
                if let Some(footer) = &footer {
                    footer
                        .validate_runs_within(parts.frame.data_len)
                        .with_context(|| path.clone())?;
                }
                footer
            }
            None => None,
        },
    };
    if !left {
        return Ok(footer);
    }
    // cladefs: whole by the keyless check, its parts' stored bytes against their CRCs, encrypted or
    // not: what a recovery holding no key yet tells of an encrypted one, never taken for torn and
    // closed again from its raw file (TASK-411.3).
    let whole = footer.is_some() && extent_frame::check(&read_whole(&file)?).is_ok();
    if whole && read_only_keys.is_none() {
        file.sync()?;
    }
    Ok(footer.filter(|_| whole))
}

/// cladefs: whether `segment`'s log is its own: there, its header naming it (`LOG_MAGIC`).
fn own_log<D: Dir>(dir: &D, segment: SegmentId) -> Result<bool, Error> {
    let log = match dir.open(&log_path(segment), false) {
        Ok(log) => log,
        Err(err) if not_found(&err) => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if log.size()? < LOG_HEADER as u64 {
        return Ok(false);
    }
    let mut header = [0; LOG_HEADER];
    log.read_at(&mut header, 0)?;
    if let Some(found) = unsupported_log_magic(&header) {
        anyhow::bail!(
            "{segment:?}'s log has unsupported format {found:?}, not {LOG_MAGIC:?}: refused"
        );
    }
    Ok(log_salt(&header, segment).is_some())
}

/// cladefs: the cell's epoch of the first commit `records`, a segment's log's, hold: the first a
/// record ends, or goes on with (TASK-92.41).
fn first_epoch(records: &[Contents]) -> Option<u64> {
    let first = records.first()?;
    let commit =
        first.commits.first().or(first.continued.as_ref().map(|continued| &continued.commit));
    commit.copied().map(epoch_of)
}

/// What recovery finds of a segment: its framed file whole; or not, and the records of its log,
/// holding commits after the WAL's start, to close it again from, with its raw data; or nothing
/// durable.
enum Found {
    Whole(Footer),
    Torn(Vec<Contents>),
    Nothing,
}

impl Found {
    /// cladefs: whether it ends `commit`, which the segment before it went on with, or goes on with
    /// it, ending none: `Some(true)` or `Some(false)`; none if neither (TASK-92.41). Its first
    /// record, of a log, ends it, or goes on with it.
    fn goes_on(&self, commit: u64) -> Option<bool> {
        let first = match self {
            Found::Whole(footer) => &footer.contents,
            Found::Torn(records) => records.first()?,
            Found::Nothing => return None,
        };
        match (first.ends(commit), first.continues(commit)) {
            (true, _) => Some(true),
            (false, true) => Some(false),
            (false, false) => None,
        }
    }

    /// The cell's epoch of the first commit it holds, if any.
    fn first_commit(&self) -> Option<u64> {
        let first = match self {
            Found::Whole(footer) => footer.contents.commits.first(),
            Found::Torn(records) => records.iter().find_map(|record| record.commits.first()),
            Found::Nothing => None,
        };
        first.copied().map(epoch_of)
    }
}

/// What a segment's log and raw file hold ([`log_records`]).
struct Logged {
    /// The whole records of its log, the commits it holds, up to the first whose runs its raw data
    /// doesn't hold ([`LogRecord`]).
    records: Vec<Contents>,
    /// Its raw data, as stored, with the runs the records hold written into it.
    data: Vec<u8>,
    /// cladefs: whether there is such a record, whose commit is then not durable, nor those after
    /// it: a flush makes a commit durable only once its record and its runs' data both are
    /// (TASK-334).
    refused: bool,
    /// cladefs: what its raw data is encrypted under and its log authenticated with, read holding
    /// the cell's keys; none read holding no key (TASK-411.5).
    encryption: Option<Arc<RawEncryption>>,
}

/// What the log of `segment` and its raw file hold ([`Logged`]); none if it has no log. Read
/// holding no key, as recovery reads, its records' MACs unchecked if it is encrypted, its data as
/// stored; cladefs: or holding `keys`, the cell's, which give its encryption, and which its header
/// and records must be authentic under (TASK-411.5).
fn log_records<D: Dir>(
    dir: &D,
    segment: SegmentId,
    keys: Option<&bucket_cell::keys::Ring>,
) -> Result<Logged, Error> {
    let bytes = match dir.open(&log_path(segment), false) {
        Ok(log) => read_file(&log, crate::MAX_LOG_BYTES)?,
        Err(err) if not_found(&err) => {
            let (records, data) = (Vec::new(), Vec::new());
            return Ok(Logged { records, data, refused: false, encryption: None });
        }
        Err(err) => return Err(err.into()),
    };
    let header = LogHeader::of(&bytes, segment);
    let encryption = match (keys, &header) {
        (Some(keys), Some(header)) => Some(header.encryption(segment, keys)?),
        _ => None,
    };
    let records = LogRecord::decode(&bytes, segment, encryption.as_deref())?;
    let raw = dir.open(&open_segment_path(segment), true)?;
    let mut data = read_file(&raw, crate::MAX_RAW_SEGMENT_BYTES)?;
    let disk_len = data.len();
    for record in &records {
        record.check_synced(disk_len).with_context(|| format!("{segment:?}'s log"))?;
    }
    let mut whole = 0usize;
    for record in &records {
        if !record.restore(&mut data, disk_len).with_context(|| format!("{segment:?}'s log"))? {
            break;
        }
        whole += 1;
    }
    let refused = whole < records.len();
    let records = records.into_iter().take(whole).map(|record| record.contents).collect();
    Ok(Logged { records, data, refused, encryption })
}

/// The footer of a segment closed again, left open, or framed part way, from the records of its
/// log that are whole, which hold a commit at least: their contents folded, stamped provisionally
/// as `cell`'s, after `last`, the footer before it, if any. cladefs: framed with it once the cell's
/// keys are known ([`Recovered::close`], TASK-411.9).
fn closed_again(
    cell: CellId,
    last: Option<&Footer>,
    records: &[Contents],
) -> Result<Footer, Error> {
    let first = records.first().and_then(last_commit);
    let first = first.context("a log closed again holds a commit")?;
    let mut chain = match last {
        Some(last) => {
            let next_segment =
                last.segment.checked_add(1).context("recovered WAL segment number overflow")?;
            Chain::new(cell, last.epoch, next_segment, last.contents.next_sequence)
        }
        None => Chain::new(cell, writer_of(first), 0, 0),
    };
    let folded = fold(cell.id, records)?;
    chain.try_close(folded).map_err(Error::from)
}

/// cladefs: the last commit `record`, a log's record, holds of: the one it goes on with past its
/// segment, if any, or its last (TASK-92.41).
fn last_commit(record: &Contents) -> Option<u64> {
    let continued = record.continued.as_ref().map(|continued| continued.commit);
    continued.or(record.commits.last().copied())
}

/// Removes the file at `path` in `dir`, unless it is gone.
fn remove<D: Dir>(dir: &D, path: &str) -> Result<(), Error> {
    match dir.remove(path) {
        Err(err) if !not_found(&err) => Err(Error::new(err).context(format!("removing {path}"))),
        _ => Ok(()),
    }
}

/// Upper-bound byte overheads per item added to an ephemeral cell's `local-checkpoint` table and
/// footer when covering uncovered segments (board 14993):
/// - table entry: 36 B + amortized block index (< 1 B) + part framing (< 1 B) <= 64 B
/// - freed extent: 16 B (`Rest::freed`) or 24 B (`Rest::punch`) + 16 B (`Spent`) <= 64 B
/// - segment key in `TableFooter::keys` (front-coded): <= 64 B
pub(crate) const CHECKPOINT_ENTRY_BOUND: u64 = 64;
pub(crate) const CHECKPOINT_FREE_BOUND: u64 = 64;
pub(crate) const CHECKPOINT_SEGMENT_BOUND: u64 = 64;

/// Upper bound on bytes that one segment's `Contents` can add to an ephemeral cell's
/// `local-checkpoint` file (board 14993).
pub(crate) fn contents_checkpoint_growth(contents: &Contents) -> u64 {
    let extents = (contents.extents.len() as u64)
        .saturating_add(contents.continued.as_ref().map_or(0, |c| c.extents.len() as u64));
    let frees = contents.frees.len() as u64;
    let root = contents.root.as_ref().map_or(0, |r| r.len() as u64);
    CHECKPOINT_SEGMENT_BOUND
        .saturating_add(extents.saturating_mul(CHECKPOINT_ENTRY_BOUND))
        .saturating_add(frees.saturating_mul(CHECKPOINT_FREE_BOUND))
        .saturating_add(root)
}

/// Maximum number of full [`Footer`] structs retained in memory per cell's [`Queue`] before
/// older durably-framed segments evict their footers and reload them on demand from disk at
/// upload time (board 17310).
const WAL_FOOTER_CACHE_LIMIT: usize = 64;

/// A segment of the WAL, closed, and not yet acknowledged: its number, lightweight metadata kept
/// in RAM for O(1) backlog scaling, optional cached [`Footer`] (evicted when deep backlogs grow
/// past [`WAL_FOOTER_CACHE_LIMIT`] and reloaded from the framed file tail on upload), whether its
/// writer's chain stamped it anew after a takeover, its data/own byte counts, and whether the
/// uploader took it.
pub(crate) struct Queued {
    pub number: u64,
    pub last_commit: u64,
    pub commit_end: Option<u64>,
    pub continues: bool,
    pub bucket_segment: u64,
    pub bucket_epoch: u64,
    pub own: Vec<(u64, u64)>,
    pub data_len: u64,
    pub footer: Option<Footer>,
    pub restamped: bool,
    pub bytes: u64,
    checkpoint_growth: u64,
    taken: bool,
}

/// The WAL's segments not yet acknowledged, in order, which the uploader takes once their
/// commits are durable and they are framed, and acknowledges in order; and its start, the cell's
/// commit before the first, which acknowledging moves on.
pub(crate) struct Queue {
    segments: VecDeque<Queued>,
    start: Option<u64>,
    /// cladefs: those acknowledged that go on with a commit the next end, held until the one ending
    /// it is acknowledged too ([`Queue::acknowledge`], TASK-338).
    held: Vec<Queued>,
    /// Incremental sum of [`Queued::bytes`] across `segments` (tracked in `u128` so saturation on
    /// `push` still decrements accurately on `acknowledge`) so [`Queue::bytes`] is O(1) (board
    /// 2654 / TASK-628).
    bytes: u128,
    /// Incremental sum of [`Queued::checkpoint_growth`] across `segments` and `held` so
    /// [`Queue::checkpoint_growth`] is O(1) (board 14993, review 483 #3046).
    checkpoint_growth: u64,
}

impl Queue {
    /// A queue of `segments`, after `start`.
    pub fn new(start: Option<u64>, segments: impl IntoIterator<Item = Queued>) -> Self {
        let segments: VecDeque<Queued> = segments.into_iter().collect();
        let bytes = segments.iter().fold(0u128, |acc, queued| acc + u128::from(queued.bytes));
        let checkpoint_growth =
            segments.iter().fold(0u64, |acc, queued| acc.saturating_add(queued.checkpoint_growth));
        Self { segments, start, held: Vec::new(), bytes, checkpoint_growth }
    }

    /// Segment `number`, closed, whose footer is `footer`, holding `bytes` of data with the
    /// extents stored on their own its footer names, as its writer's chain stamped it as it closed.
    pub fn push(&mut self, number: u64, footer: Footer, bytes: u64) {
        let queued = Queued::new(number, footer, false, bytes);
        self.bytes += u128::from(queued.bytes);
        self.checkpoint_growth = self.checkpoint_growth.saturating_add(queued.checkpoint_growth);
        self.segments.push_back(queued);
    }

    /// Evicts cached [`Footer`] structs from queued segments past [`WAL_FOOTER_CACHE_LIMIT`] when
    /// `can_evict(number)` confirms the segment's framed file is already durable on disk and not
    /// restamped (board 17310).
    pub fn evict_excess_footers(&mut self, can_evict: impl Fn(u64) -> bool) {
        if self.segments.len() <= WAL_FOOTER_CACHE_LIMIT {
            return;
        }
        let mut cached = self.segments.iter().filter(|q| q.footer.is_some()).count();
        if cached <= WAL_FOOTER_CACHE_LIMIT {
            return;
        }
        // Evict from the back first (deepest backlog segments furthest from upload) so the front
        // window stays hot in RAM.
        for queued in self.segments.iter_mut().rev() {
            if cached <= WAL_FOOTER_CACHE_LIMIT {
                break;
            }
            if queued.footer.is_some()
                && !queued.taken
                && !queued.restamped
                && can_evict(queued.number)
            {
                queued.footer = None;
                cached -= 1;
            }
        }
    }

    /// The bytes of the segments not yet acknowledged: what the uploader's lag counts.
    pub fn bytes(&self) -> u64 {
        self.bytes.min(u128::from(u64::MAX)) as u64
    }

    /// Read-only view of queued closed segments in order (used by v21 local EBS hole-punching;
    /// board 17310).
    pub fn queued_segments(&self) -> &VecDeque<Queued> {
        &self.segments
    }

    /// Returns whether the queue holds no un-acknowledged closed segments.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty() && self.held.is_empty()
    }

    /// Upper bound on bytes that queued segments not yet covered by a local checkpoint can add to
    /// an ephemeral cell's `local-checkpoint` file on its next rewrite (board 14993).
    pub fn checkpoint_growth(&self) -> u64 {
        self.checkpoint_growth
    }

    /// Takes the segments not yet taken, in order, `limit` of them at most: up to the first of
    /// commits past `durable`, the last commit durable, or `framing` says is being framed, whose
    /// framed file is what is uploaded.
    pub fn take(
        &mut self,
        durable: u64,
        framing: impl Fn(u64) -> bool,
        limit: usize,
    ) -> Vec<&Queued> {
        let mut taken = Vec::new();
        for queued in self.segments.iter_mut().filter(|queued| !queued.taken) {
            if taken.len() == limit || queued.last_commit > durable || framing(queued.number) {
                break;
            }
            queued.taken = true;
            taken.push(&*queued);
        }
        taken
    }

    /// Marks segments in `numbers` untaken again when taking or gathering them fails transiently
    /// before they are handed to the bucket writer (board 15015, review 245).
    pub fn untake(&mut self, numbers: &[u64]) {
        for queued in &mut self.segments {
            if numbers.contains(&queued.number) {
                queued.taken = false;
            }
        }
    }

    /// Numbers of untaken durable segments (up to `limit`) whose framed files are still being
    /// written (`writing`), in order.
    pub fn pending_writing(
        &self,
        durable: u64,
        limit: usize,
        writing: impl Fn(u64) -> bool,
    ) -> Vec<u64> {
        let mut pending = Vec::new();
        let mut seen = 0;
        for queued in self.segments.iter().filter(|queued| !queued.taken) {
            if seen == limit || queued.last_commit > durable {
                break;
            }
            seen += 1;
            if writing(queued.number) {
                pending.push(queued.number);
            }
        }
        pending
    }

    /// If the queue begins with `numbers` in exact order, returns the WAL start commit after
    /// acknowledging all of them (the last commit in `numbers`, falling back to `self.start`).
    pub fn start_after(&self, numbers: &[u64]) -> Option<Option<u64>> {
        if self.segments.len() < numbers.len() {
            return None;
        }
        let mut after = self.start;
        for (queued, &number) in self.segments.iter().zip(numbers) {
            if queued.number != number {
                return None;
            }
            after = queued.commit_end.or(after);
        }
        Some(after)
    }

    /// Longest prefix of `self.segments` up to `max_len` that ends at a complete commit boundary
    /// (not mid-continuation), so durable bucket-acknowledged segments can be locally released
    /// even while a later segment is still syncing (review 256 #1403).
    pub fn complete_prefix(&self, max_len: usize) -> usize {
        let mut len = max_len.min(self.segments.len());
        while len > 0 && self.segments[len - 1].continues {
            len -= 1;
        }
        len
    }

    /// cladefs: the segments, from the first, whose commits are `durable` or before, ending where
    /// no commit goes on past them, by their numbers, with their footers: what an ephemeral cell's
    /// checkpoint covers (doc-25, TASK-698.2).
    pub fn covering(&self, durable: u64) -> Vec<(u64, Footer)> {
        let durable = self.segments.iter().take_while(|queued| queued.last_commit <= durable);
        let mut covering: Vec<_> = durable
            .map(|queued| {
                (
                    queued.number,
                    queued
                        .footer
                        .as_ref()
                        .expect("ephemeral queued segments retain footers")
                        .clone(),
                )
            })
            .collect();
        while covering.last().is_some_and(|(_, footer)| footer.contents.continued.is_some()) {
            covering.pop();
        }
        covering
    }

    /// Overrides the bucket `(segment, epoch)` for a queued segment whose bucket number shifted
    /// after an earlier coalesced upload group and marks it `restamped = true` (board 17309).
    pub fn set_shifted(&mut self, number: u64, bucket_segment: u64, bucket_epoch: u64) {
        if let Some(queued) = self.segments.iter_mut().find(|q| q.number == number) {
            queued.bucket_segment = bucket_segment;
            queued.bucket_epoch = bucket_epoch;
            queued.restamped = true;
        }
    }

    /// Segment `number`, the first, is acknowledged: it leaves the queue, which goes on from its
    /// last commit. Returns the segments whose acknowledgements are whole now, which their cell
    /// may let go of: it, and those held before it; none if it goes on with a commit, which it is
    /// held for, until the segment ending that commit is acknowledged (TASK-338). Let go of before,
    /// its files leaving for the host's cache, the start not yet past the commit, a crash left the
    /// segments before and after it, the commit's runs in it missing, and an opening closed the
    /// commit's first segment again without it, losing it and those after, durable. None if it is
    /// not the first.
    pub fn acknowledge(&mut self, number: u64) -> Option<Vec<Queued>> {
        if self.segments.front().is_none_or(|queued| queued.number != number) {
            return None;
        }
        let queued = self.segments.pop_front().unwrap();
        self.bytes = self.bytes.saturating_sub(u128::from(queued.bytes));
        self.start = queued.commit_end.or(self.start);
        let continues = queued.continues;
        self.held.push(queued);
        if continues {
            Some(Vec::new())
        } else {
            let released = std::mem::take(&mut self.held);
            for done in &released {
                self.checkpoint_growth =
                    self.checkpoint_growth.saturating_sub(done.checkpoint_growth);
            }
            if self.segments.is_empty() {
                self.checkpoint_growth = 0;
            }
            Some(released)
        }
    }
}

impl Queued {
    /// Whether the uploader has already taken this queued segment.
    pub fn is_taken(&self) -> bool {
        self.taken
    }

    /// cladefs: the bytes of its data: what it holds but its footer's extents stored on their own
    /// (doc-27: what its density is measured against once acknowledged).
    pub fn data_len(&self) -> u64 {
        self.data_len
    }

    /// Bucket object locations for extents stored on their own in this segment.
    pub fn own_locations(
        &self,
        cell: CellId,
        paths: bucket_cell::layout::Paths,
    ) -> Vec<(extent_device::ExtentId, extent_frame::segment::Location)> {
        self.own
            .iter()
            .map(|&(sequence, len)| {
                let extent = extent_device::ExtentId::new(cell.id, sequence);
                let key = paths.extent(cell, self.bucket_epoch, self.bucket_segment, extent);
                (extent, extent_frame::segment::Location { key: key.into(), offset: 0, len })
            })
            .collect()
    }

    pub fn new(number: u64, footer: Footer, restamped: bool, bytes: u64) -> Self {
        let last_commit = footer_last(&footer);
        let commit_end = footer.contents.commits.last().copied();
        let continues = footer.contents.continued.is_some();
        let bucket_segment = footer.segment;
        let bucket_epoch = footer.epoch;
        let own = footer.contents.own.clone();
        let own_bytes: u64 = own.iter().map(|(_, len)| len).sum();
        let data_len = bytes.saturating_sub(own_bytes);
        let checkpoint_growth = contents_checkpoint_growth(&footer.contents);
        Self {
            number,
            last_commit,
            commit_end,
            continues,
            bucket_segment,
            bucket_epoch,
            own,
            data_len,
            footer: Some(footer),
            restamped,
            bytes,
            checkpoint_growth,
            taken: false,
        }
    }
}
