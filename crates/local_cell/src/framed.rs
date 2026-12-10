// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Files of extents' data as reads find them: raw, as written, or framed (`extent_frame`), their
//! parts compressed; and the parts of framed files read lately, unpacked.

use crate::dir::File;
use crate::raw::RawFile;
use anyhow::{Context as _, Error, bail};
use bucket_cell::fetch::{PartBytes, PartMemory};
use bucket_cell::lru::LruMap;
use extent_frame::{ALIGN, Corrupt, Encoding, Frame, Keys, PART, Parts, Stored, TRAILER};
use std::io;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The alignment of I/O that bypasses the host's page cache: the largest block size a cell has.
pub(crate) const ALIGNMENT: usize = 4096;

/// The largest framed local file (segment or own extent) read whole or by tail before checking
/// CRCs/MACs: a raw segment's ceiling plus the largest valid `extent_frame` tail (board 14728).
pub const MAX_FRAMED_BYTES: u64 = crate::MAX_RAW_SEGMENT_BYTES + extent_frame::MAX_TAIL_LEN;

/// A buffer aligned for I/O that bypasses the host's page cache: what reads of extents' files
/// read into, and what holds the parts of framed files unpacked lately.
pub struct Aligned {
    bytes: Vec<u8>,
    start: usize,
    len: usize,
}

impl Aligned {
    pub(crate) const fn empty() -> Self {
        Self { bytes: Vec::new(), start: 0, len: 0 }
    }

    pub fn new(len: usize) -> Self {
        let bytes = vec![0; len + ALIGNMENT];
        let start = bytes.as_ptr().align_offset(ALIGNMENT);
        Self { bytes, start, len }
    }

    /// Ensures the aligned slice holds at least `len` bytes, reusing backing storage across
    /// calls without zero-filling (for write scratch buffers overwritten before I/O, board 15417).
    pub(crate) fn ensure_capacity(&mut self, len: usize) {
        if self.len >= len {
            return;
        }
        let need = len + ALIGNMENT;
        if self.bytes.len() < need {
            self.bytes.resize(need, 0);
        }
        self.start = self.bytes.as_ptr().align_offset(ALIGNMENT);
        self.len = self.bytes.len() - self.start;
    }

    /// Like [`Self::ensure_capacity`], but allocates exact capacity (`reserve_exact`) so a
    /// thread-local scratch buffer never grows geometrically past its configured ceiling
    /// (review 1036 #5675).
    pub(crate) fn ensure_capacity_exact(&mut self, len: usize) {
        if self.len >= len {
            return;
        }
        let need = len + ALIGNMENT;
        if self.bytes.len() < need {
            if self.bytes.capacity() < need {
                self.bytes.reserve_exact(need - self.bytes.len());
            }
            self.bytes.resize(need, 0);
        }
        self.start = self.bytes.as_ptr().align_offset(ALIGNMENT);
        self.len = self.bytes.len() - self.start;
    }

    /// Zeroes the entire backing buffer, including any alignment prefix/suffix outside the current
    /// aligned slice, so switching owners cannot leak stale bytes across future reallocations
    /// (review 302).
    pub(crate) fn clear(&mut self) {
        self.bytes.fill(0);
    }

    /// Releases oversized backing storage past `max_cap` bytes so a large one-off write does not
    /// pin memory on a thread-local scratch buffer.
    pub(crate) fn shrink_if_over(&mut self, max_cap: usize) {
        if self.bytes.capacity() > max_cap {
            *self = Self::empty();
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[self.start..self.start + self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[self.start..self.start + self.len]
    }

    /// cladefs: the bytes it holds of memory, its alignment's among them.
    fn held(&self) -> u64 {
        self.bytes.capacity() as u64
    }

    /// Its `len` bytes from `skip`, in the buffer still.
    fn within(mut self, skip: usize, len: usize) -> Self {
        assert!(skip + len <= self.len, "{len} bytes from {skip} of {}", self.len);
        self.start += skip;
        self.len = len;
        self
    }
}

impl std::ops::Deref for Aligned {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for Aligned {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// `len` bytes at `at` in `file`, read in whole aligned blocks, as reads of extents' files that
/// bypass the host's page cache must be (`O_DIRECT` on Linux), and left in them: a part's stored
/// bytes are read on each page-in that unpacks it (TASK-92.19).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn read_aligned<F: File>(file: &F, at: u64, len: usize) -> io::Result<Aligned> {
    let align = ALIGNMENT as u64;
    let start = at.checked_div(align).and_then(|q| q.checked_mul(align)).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "aligned read start overflow")
    })?;
    let end = at
        .checked_add(len as u64)
        .map(|n| n.div_ceil(align))
        .and_then(|q| q.checked_mul(align))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "aligned read end overflow"))?;
    let span = end
        .checked_sub(start)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "aligned read span overflow"))?;
    let skip = at
        .checked_sub(start)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "aligned read skip overflow"))?;
    let mut buf = Aligned::new(span);
    file.read_at(buf.as_mut_slice(), start)?;
    Ok(buf.within(skip, len))
}

/// The whole of `file`, read in aligned blocks, bounded by [`MAX_FRAMED_BYTES`] before allocating
/// (board 14728).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn read_whole<F: File>(file: &F) -> io::Result<Vec<u8>> {
    let size = file.size()?;
    if size > MAX_FRAMED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("framed file of {size} bytes exceeds limit of {MAX_FRAMED_BYTES}"),
        ));
    }
    let len = usize::try_from(size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "framed file length overflow"))?;
    Ok(read_aligned(file, 0, len)?.as_slice().to_vec())
}

/// cladefs: the whole of the framed file `file`, checked: its frame, and each part's stored bytes
/// against its CRC ([`extent_frame::check`]). What a host sends on as it is, as its uploader does
/// the segments its cell closed, goes so, or not at all (TASK-153.11). Read through the cell's
/// page cache (`local_cell::pages`), which holds what a framing wrote, its writing back left to
/// the making durable after (`segments::make_durable`): a read around the cache waited for the
/// host's disk to write it first, behind a disk VMs share, and read back from the disk what the
/// cache held (TASK-401). Bounded by [`MAX_FRAMED_BYTES`] before allocating (board 14728).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn read_object<F: File>(file: &F) -> io::Result<Vec<u8>> {
    let size = file.size()?;
    read_object_exact(file, size)
}

/// Like [`read_object`], verifying that `file`'s current on-disk length equals the admitted
/// `expected` budget grant before allocating or reading so a changed or corrupted file cannot
/// allocate beyond its byte grant (review 487 #3077).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn read_object_exact<F: File>(file: &F, expected: u64) -> io::Result<Vec<u8>> {
    if expected > MAX_FRAMED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("framed object of {expected} bytes exceeds limit of {MAX_FRAMED_BYTES}"),
        ));
    }
    let size = file.size()?;
    if size != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("framed object length changed from admitted {expected} to {size} bytes"),
        ));
    }
    let len = usize::try_from(expected)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "framed object length overflow"))?;
    let mut bytes = vec![0; len];
    file.read_at(&mut bytes, 0)?;
    extent_frame::check(&bytes)
        .map_err(|corrupt| io::Error::new(io::ErrorKind::InvalidData, corrupt))?;
    Ok(bytes)
}

/// cladefs: the parts of a framed file's last bytes, `suffix`, read holding `keys`, if they pass
/// their checks (TASK-411.3): one in the clear does not (TASK-411.28). One under a key `keys`
/// doesn't hold fails it, never taken for a file not whole.
fn parts_of(suffix: &[u8], keys: &dyn Keys) -> Result<Option<Parts>, Error> {
    match Parts::of_suffix(suffix, keys) {
        Ok(parts) => Ok(Some(parts)),
        Err(extent_frame::Error::Corrupt(_)) => Ok(None),
        Err(err @ (extent_frame::Error::NoKey(_) | extent_frame::Error::Format(_))) => {
            Err(err.into())
        }
    }
}

/// cladefs: none, of a framed file not whole, whose last bytes are `suffix`; unless they are a
/// frame's of a version this build doesn't read: refused, never taken for a file a crash left torn,
/// which recovery deletes (hotbed review 85), as a rollback past a frame's version would have it.
fn not_whole<T>(suffix: &[u8]) -> Result<Option<T>, Error> {
    match extent_frame::refused(suffix) {
        Some(refused) => bail!("a framed file of another build: {refused}"),
        None => Ok(None),
    }
}

/// The parts of the framed file `file`, and its footer, if it is whole: its trailer, table and
/// footer pass their checks. Its parts are checked as they are read. cladefs: by a reader holding
/// `keys`, the cell's (TASK-411.3). Bounded by [`Frame::of_trailer`] and [`MAX_FRAMED_BYTES`]
/// before reading the tail (board 14728).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn read_frame<F: File>(
    file: &F,
    keys: &dyn Keys,
) -> Result<Option<(Parts, Vec<u8>)>, Error> {
    let size = file.size()?;
    let Some(at) = size.checked_sub(TRAILER) else { return Ok(None) };
    let trailer_len = usize::try_from(TRAILER).map_err(|_| anyhow::anyhow!("trailer length"))?;
    let trailer = read_aligned(file, at, trailer_len)?;
    let Ok(frame) = Frame::of_trailer(trailer.as_slice()) else {
        return not_whole(trailer.as_slice());
    };
    if frame.size() != size || size > MAX_FRAMED_BYTES {
        return Ok(None);
    }
    // The frame's size, its parts' and tail's, is the file's, at most MAX_FRAMED_BYTES: a tail
    // past either is a frame decoded wrong, never a file a crash left torn.
    let tail_len = size
        .checked_sub(frame.stored_len)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| anyhow::anyhow!("a frame's tail past its size"))?;
    let tail = read_aligned(file, frame.stored_len, tail_len)?;
    let tail = tail.as_slice();
    let Some(parts) = parts_of(tail, keys)? else { return Ok(None) };
    let footer_len =
        usize::try_from(frame.footer_len).map_err(|_| anyhow::anyhow!("footer length"))?;
    let Some(footer_slice) = tail.get(..footer_len) else { return Ok(None) };
    let Ok(footer) = parts.check_footer(footer_slice) else {
        return Ok(None);
    };
    let footer = footer.to_vec();
    Ok(Some((parts, footer)))
}

/// cladefs: the parts of the framed file `file`, if its trailer and table pass their checks: read
/// from the blocks they are in alone, the last, but for a table that begins before them, and not
/// its footer, which reading its data needs not (TASK-92.2). Its parts are checked as they are
/// read. cladefs: by a reader holding `keys`, the cell's (TASK-411.3). Bounded by
/// [`Frame::of_trailer`] and [`MAX_FRAMED_BYTES`] before reading the table (board 14728).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn read_parts<F: File>(file: &F, keys: &dyn Keys) -> Result<Option<Parts>, Error> {
    let size = file.size()?;
    let Some(trailer) = size.checked_sub(TRAILER) else { return Ok(None) };
    let Some(last) = trailer.checked_div(ALIGN).and_then(|q| q.checked_mul(ALIGN)) else {
        return Ok(None);
    };
    // `last` is at most the trailer's start, within the file: its suffix a block and a trailer.
    let suffix_len = size
        .checked_sub(last)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| anyhow::anyhow!("a framed file's last block past its size"))?;
    let suffix = read_aligned(file, last, suffix_len)?;
    let Ok(frame) = Frame::of_trailer(suffix.as_slice()) else {
        return not_whole(suffix.as_slice());
    };
    if frame.size() != size || size > MAX_FRAMED_BYTES {
        return Ok(None);
    }
    let table = frame.table().start;
    let suffix = if table >= last {
        suffix
    } else {
        // The table is within the frame, whose size is the file's (checked above).
        let table_len = size
            .checked_sub(table)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| anyhow::anyhow!("a frame's table past its size"))?;
        read_aligned(file, table, table_len)?
    };
    parts_of(suffix.as_slice(), keys)
}

/// Numbers the framed files opened, for the parts unpacked to name them by.
// Numbers the process gives out: unique among simulated hosts too, all it asks.
static OPENED: AtomicU64 = AtomicU64::new(0);

/// A framed file, open, and where its parts are.
pub(crate) struct Framed<F> {
    pub file: Arc<F>,
    pub parts: Parts,
    /// Its opening's number.
    id: u64,
    /// The host's unpacked-part cache holding parts unpacked from this opening.
    unpacked: Arc<Unpacked>,
}

impl<F: File> Framed<F> {
    pub(crate) fn new(file: Arc<F>, parts: Parts, unpacked: Arc<Unpacked>) -> Self {
        Self { file, parts, id: OPENED.fetch_add(1, Ordering::Relaxed), unpacked }
    }

    /// The framed file `file`, which must be whole, as far as its trailer and table say; `path`
    /// names it. cladefs: read holding `keys`, the cell's (TASK-411.3).
    pub(crate) fn open(
        file: F,
        path: &str,
        keys: &dyn Keys,
        unpacked: Arc<Unpacked>,
    ) -> Result<Self, Error> {
        match read_parts(&file, keys).with_context(|| path.to_owned())? {
            Some(parts) => Ok(Self::new(Arc::new(file), parts, unpacked)),
            None => bail!("{path} is not a whole framed file"),
        }
    }

    /// The bytes the file takes.
    pub(crate) fn size(&self) -> u64 {
        self.parts.frame.size()
    }

    /// Whether no read uses it: only what keeps it open holds it.
    fn is_idle(self: &Arc<Self>) -> bool {
        Arc::strong_count(self) == 1 && Arc::strong_count(&self.file) == 1
    }
}

/// cladefs: its parts unpacked go with it, which no read finds once it is gone, its opening's
/// number never another's (TASK-603).
impl<F> Drop for Framed<F> {
    fn drop(&mut self) {
        self.unpacked.forget(self.id);
    }
}

/// cladefs: framed files kept open, by their keys: at most `limit` of them, but for those reads
/// use, the least lately read of the others closing as more open; not all of them, which reads
/// would open again, each opening anew a file whose parts unpacked no read finds then (TASK-92.2).
pub(crate) struct Files<K: Ord, F> {
    files: LruMap<K, Arc<Framed<F>>>,
    limit: usize,
}

/// cladefs: its files let go of least lately read first: the last holder of a file writes its
/// dirty pages back as it goes, and so in an order the cell's reads decide, not the map's, which
/// differs from one run to the next (TASK-675).
impl<K: Ord, F> Drop for Files<K, F> {
    fn drop(&mut self) {
        let files = std::mem::take(&mut self.files).into_lru_values();
        // A vector's elements drop in order, first to last.
        drop(files);
    }
}

impl<K: Copy + Ord, F: File> Files<K, F> {
    pub(crate) fn new(limit: usize) -> Self {
        Self { files: LruMap::new(), limit }
    }

    /// The file of `key`, if open, read now.
    pub(crate) fn get(&mut self, key: K) -> Option<Arc<Framed<F>>> {
        self.files.get(&key).cloned()
    }

    /// Keeps `file` open, the file of `key`, read now, unless one is open already, as one opened
    /// meanwhile: returns the one kept. The least lately read of those no read uses close, while
    /// more than `limit` are open.
    pub(crate) fn insert(&mut self, key: K, file: Arc<Framed<F>>) -> Arc<Framed<F>> {
        if let Some(open) = self.get(key) {
            return open;
        }
        self.files.insert(key, file.clone());
        let excess = self.files.len().saturating_sub(self.limit);
        let idle: Vec<K> = self
            .files
            .iter_lru()
            .filter(|(_, file)| file.is_idle())
            .take(excess)
            .map(|(key, _)| *key)
            .collect();
        for key in idle {
            self.files.remove(&key);
        }
        file
    }

    /// Closes the file of `key`, if open.
    pub(crate) fn remove(&mut self, key: K) {
        self.files.remove(&key);
    }
}

/// A file of extents' data, open.
pub(crate) enum Source<F> {
    /// Raw, as written: an open segment's, or an open extent's own. cladefs: encrypted, if the
    /// cell is, which reads decrypt (TASK-411.5).
    Raw(Arc<RawFile<F>>),
    /// Framed: a closed segment's, or a sealed extent's own.
    Framed(Arc<Framed<F>>),
}

impl<F> Clone for Source<F> {
    fn clone(&self) -> Self {
        match self {
            Self::Raw(file) => Self::Raw(file.clone()),
            Self::Framed(framed) => Self::Framed(framed.clone()),
        }
    }
}

impl<F: File> Source<F> {
    /// The parts of where `len` bytes at `at` in its data are, to `parts`: unpacked lately, as
    /// `unpacked` keeps them, or not. cladefs: fails with [`Corrupt`] if they are past its data, as
    /// an index would place them that names another file made at its path (TASK-79.38). A framed
    /// file's part stored raw is read whole and checked against its CRC, as one stored compressed
    /// is, not read in place: so no byte of a framed file reaches a reader unchecked (TASK-153.11).
    pub(crate) fn locate(
        &self,
        at: u64,
        len: u64,
        unpacked: &Unpacked,
        parts: &mut Vec<Located<F>>,
    ) -> Result<(), Corrupt> {
        let framed = match self {
            Self::Raw(file) => {
                push_data(parts, file, at, len);
                return Ok(());
            }
            Self::Framed(framed) => framed,
        };
        let frame = &framed.parts.frame;
        if at.checked_add(len).is_none_or(|end| end > frame.data_len) {
            let data_len = frame.data_len;
            return Err(Corrupt(format!("{len} bytes at {at}, past a framed file's {data_len}")));
        }
        for part in frame.parts_of(at..at + len) {
            let opened = framed.parts.part(part)?;
            let place = opened.place.clone();
            let (from, to) = (at.max(place.start), (at + len).min(place.end));
            let (skip, len) = (from - place.start, to - from);
            let key = (framed.id, part);
            parts.push(match unpacked.get(key) {
                Some(bytes) => Located::Unpacked { bytes, skip, len },
                None => Located::Packed {
                    part: Packed { file: framed.file.clone(), part: opened, key },
                    skip,
                    len,
                },
            });
        }
        Ok(())
    }
}

/// Adds `len` bytes at `offset` in `file`, a raw file, to `parts`, extending the last if they
/// follow it.
fn push_data<F>(parts: &mut Vec<Located<F>>, file: &Arc<RawFile<F>>, offset: u64, len: u64) {
    if let Some(Located::Data { file: last, offset: last_offset, len: last_len }) = parts.last_mut()
        && Arc::ptr_eq(last, file)
        && *last_offset + *last_len == offset
    {
        *last_len += len;
        return;
    }
    parts.push(Located::Data { file: file.clone(), offset, len });
}

/// A piece of a range of an extent, located ([`crate::LocalCell::locate`]): bytes of a raw file;
/// bytes of a part of a framed file, which [`crate::LocalCell::unpack`] checks and unpacks from its
/// stored bytes; bytes of a part unpacked lately; or zeros, where nothing was written.
pub enum Located<F> {
    /// cladefs: bytes of a raw file, which the cell wrote lately and has not framed: an open
    /// segment's, or an open extent's own. No CRC covers them (TASK-153.11). Reads of them go
    /// through the cell's page cache (`local_cell::pages`). cladefs: an
    /// encrypted cell's are encrypted, a sector at a time: a reader of the file's stored bytes
    /// reads [`RawFile::read_range`] and decrypts it ([`RawFile::decrypt`]), as reading the
    /// [`RawFile`] itself does (TASK-411.5).
    Data {
        file: Arc<RawFile<F>>,
        offset: u64,
        len: u64,
    },
    /// `len` bytes from `skip` in the part.
    Packed {
        part: Packed<F>,
        skip: u64,
        len: u64,
    },
    Unpacked {
        bytes: PartBytes,
        skip: u64,
        len: u64,
    },
    Zeros(u64),
}

impl<F> Located<F> {
    /// The bytes of the extent it is.
    pub fn len(&self) -> u64 {
        match self {
            Self::Data { len, .. } | Self::Packed { len, .. } | Self::Unpacked { len, .. } => *len,
            Self::Zeros(len) => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A part of a framed file, stored raw or compressed: read whole, to be checked against its CRC,
/// opened if encrypted, and unpacked.
pub struct Packed<F> {
    pub file: Arc<F>,
    /// cladefs: the part, as its file's tail says it is stored and opened (TASK-411.2).
    part: extent_frame::Part,
    /// Its name among the parts unpacked.
    key: Key,
}

impl<F> Packed<F> {
    /// Where and how it is stored.
    pub fn stored(&self) -> &Stored {
        &self.part.stored
    }

    /// The range of the file a read of its stored bytes reads, in whole aligned blocks: as far as
    /// the file goes, which may end before the range does.
    pub fn read_range(&self) -> Range<u64> {
        let start = self.stored().offset;
        start..(start + self.stored().len).next_multiple_of(ALIGN)
    }

    /// The part, unpacked from `stored`, its stored bytes and any after them, read from its file,
    /// checked against its CRC, opened in place if encrypted (TASK-411.2), and kept in `unpacked`:
    /// one stored compressed unpacked into what keeps it (reusing an evicted `PartMemory` buffer
    /// when full to avoid 1 MiB mmap/page-fault churn, board 12313), rather than copied there
    /// (TASK-92.19); one stored raw kept in the buffer it was read into, which a page-in reads all
    /// of, uncopied (TASK-153.11).
    pub(crate) fn unpack(
        &self,
        mut stored: Aligned,
        unpacked: &Unpacked,
    ) -> Result<PartBytes, Error> {
        let len = self.part.len();
        debug_assert!(len <= PART);
        let bytes = match self.stored().encoding {
            Encoding::Raw => {
                // A raw part's stored bytes are as long as it is (`Frame::stored_in`).
                self.part.open(stored.as_mut_slice()).map_err(unread)?;
                let part = stored.within(0, len as usize);
                let held = part.held();
                PartBytes::from_owned(Arc::new(part), held)
            }
            Encoding::Zstd => {
                let mut out = unpacked
                    .take_spare_buf(len as usize)
                    .unwrap_or_else(|| vec![0; len as usize].into_boxed_slice());
                self.part.unpack_into(stored.as_mut_slice(), &mut out).map_err(unread)?;
                UNPACKS.fetch_add(1, Ordering::Relaxed);
                PartBytes::from_box(out)
            }
        };
        Ok(unpacked.put(self.key, bytes))
    }
}

/// How many parts stored compressed this process unpacked.
static UNPACKS: AtomicU64 = AtomicU64::new(0);

/// cladefs: why a part of a framed file was not read, as the cell's reads fail: a part corrupt by
/// [`Corrupt`] alone, as before parts were encrypted; one encrypted under a key the cell doesn't
/// hold by `extent_frame::Error::NoKey` (TASK-411.2).
fn unread(error: extent_frame::Error) -> Error {
    match error {
        extent_frame::Error::Corrupt(corrupt) => corrupt.into(),
        error => error.into(),
    }
}

/// How many parts stored compressed this process unpacked (decompressed) since it started: a
/// part read again once it is no longer kept unpacked is unpacked again.
pub fn unpacks() -> u64 {
    UNPACKS.load(Ordering::Relaxed)
}

/// The parts of framed files unpacked lately, unified with `bucket_cell::fetch::PartMemory`
/// (board 6026): counted once under the daemon's governor alongside fetched bucket parts.
pub struct Unpacked {
    parts: Arc<PartMemory>,
}

impl Default for Unpacked {
    fn default() -> Self {
        Self { parts: PartMemory::new(bucket_cell::fetch::RECENT) }
    }
}

/// A part unpacked: its file's opening, and its number.
type Key = (u64, u64);

/// cladefs: the process's default host's parts unpacked lately outside `madsim` ([`Unpacked`]),
/// sharing `bucket_cell::fetch`'s unified `PartMemory` off Shuttle (board 6026). Under Shuttle,
/// an execution's: each run of a schedule starts with nothing unpacked, as its replay does, and
/// runs at once evict none of each other's parts (TASK-675).
#[cfg(not(madsim))]
pub fn unpacked() -> &'static Unpacked {
    #[cfg(not(feature = "shuttle"))]
    {
        crate::Host::process().unpacked()
    }
    #[cfg(feature = "shuttle")]
    {
        shuttle::lazy_static! {
            static ref UNPACKED: Arc<Unpacked> = Arc::new(Unpacked {
                parts: PartMemory::new(bucket_cell::fetch::RECENT),
            });
        }
        &UNPACKED
    }
}

/// cladefs: `Arc<Unpacked>` for a cell directory: its host's, or, for `MemDir` / Shuttle, an
/// isolated or Shuttle-execution-scoped cache.
pub(crate) fn unpacked_for(host: Option<&Arc<crate::Host>>) -> Arc<Unpacked> {
    #[cfg(feature = "shuttle")]
    {
        let _ = host;
        shuttle::lazy_static! {
            static ref UNPACKED: Arc<Unpacked> = Arc::new(Unpacked {
                parts: PartMemory::new(bucket_cell::fetch::RECENT),
            });
        }
        Arc::clone(&UNPACKED)
    }
    #[cfg(not(feature = "shuttle"))]
    {
        if let Some(host) = host {
            return Arc::clone(host.unpacked());
        }
        #[cfg(not(madsim))]
        {
            Arc::clone(crate::Host::process().unpacked())
        }
        #[cfg(madsim)]
        {
            Arc::new(Unpacked::default())
        }
    }
}

impl Unpacked {
    /// Creates an [`Unpacked`] cache backed by `parts`.
    pub(crate) fn new(parts: Arc<PartMemory>) -> Arc<Self> {
        Arc::new(Self { parts })
    }
    /// cladefs: the bytes of the parts it keeps.
    pub fn bytes(&self) -> u64 {
        self.parts.bytes()
    }

    /// cladefs: lets go of the parts least lately read until it keeps `bytes` at most.
    pub fn evict_to(&self, bytes: u64) {
        self.parts.evict_to(bytes);
    }

    /// cladefs: lets go of the parts of the file of the opening `file`.
    fn forget(&self, file: u64) {
        self.parts.forget_local(file);
    }

    fn get(&self, key: Key) -> Option<PartBytes> {
        self.parts.get_local(key.0, key.1)
    }

    fn put(&self, key: Key, bytes: PartBytes) -> PartBytes {
        self.parts.put_local(key.0, key.1, bytes)
    }

    fn take_spare_buf(&self, len: usize) -> Option<Box<[u8]>> {
        self.parts.take_spare_buf(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Dir as _, MemDir};

    /// cladefs TASK-603: what is kept unpacked is counted, evicted to what it is asked, and a
    /// framed file's parts go with the file, which no read finds after.
    #[test]
    fn parts_unpacked_are_counted_and_go_with_their_files() {
        let dir = MemDir::new();
        let file = dir.create("framed", true).unwrap();
        let bytes = extent_frame::framed(
            &[7; 4096],
            &[],
            bucket_cell::testing::encrypting(bucket_cell::layout::test_cell(1)),
        );
        file.write_at(&bytes, 0).unwrap();
        let framed = Framed::new(
            Arc::new(file),
            Parts::of(&bytes, &extent_frame::NoKeys).unwrap(),
            unpacked_for(None),
        );
        let before = unpacked().bytes();
        let part = || {
            let aligned = Arc::new(Aligned::new(4096));
            let held = aligned.held();
            PartBytes::from_owned(aligned, held)
        };
        let held = part().held();
        unpacked().put((framed.id, 0), part());
        unpacked().put((framed.id, 1), part());
        assert_eq!(unpacked().bytes(), before + 2 * held);
        drop(framed);
        assert_eq!(unpacked().bytes(), before);
        unpacked().put((u64::MAX, 0), part());
        unpacked().evict_to(before);
        assert_eq!(unpacked().bytes(), before);
    }

    /// cladefs: bytes past a framed file's data are located nowhere in it: an index naming them, as
    /// one of a file gone and made anew would, is corrupt, which reads fail on, and the cell's
    /// state is not poisoned by a panic (TASK-79.38).
    #[test]
    fn bytes_past_the_data_are_located_nowhere() {
        let dir = MemDir::new();
        let file = dir.create("framed", true).unwrap();
        let bytes = extent_frame::framed(
            &[7; 4096],
            &[],
            bucket_cell::testing::encrypting(bucket_cell::layout::test_cell(1)),
        );
        file.write_at(&bytes, 0).unwrap();
        let framed = Framed::new(
            Arc::new(file),
            Parts::of(&bytes, &extent_frame::NoKeys).unwrap(),
            unpacked_for(None),
        );
        let source = Source::Framed(Arc::new(framed));
        let mut parts = Vec::new();
        let corrupt = source.locate(2 * PART, 4096, &Unpacked::default(), &mut parts).unwrap_err();
        assert_eq!(
            corrupt.to_string(),
            format!("4096 bytes at {}, past a framed file's 4096", 2 * PART)
        );
        assert_eq!(parts.len(), 0);
        source.locate(0, 4096, &Unpacked::default(), &mut parts).unwrap();
        assert_eq!(parts.len(), 1);
    }

    /// A framed file of a frame version this build doesn't read, a newer build's, is refused, never
    /// taken for one a crash left torn, which recovery deletes, its commits with it (hotbed review
    /// 85); one cut short still reads as not whole.
    #[test]
    fn framed_files_of_another_version_are_refused_not_torn() {
        let dir = MemDir::new();
        let bytes = extent_frame::framed(
            &[7; 4096],
            b"footer",
            bucket_cell::testing::encrypting(bucket_cell::layout::test_cell(1)),
        );
        let mut newer = bytes.clone();
        let version = newer.len() - 12;
        newer[version..version + 4].copy_from_slice(&4u32.to_le_bytes());
        let file = dir.create("newer", true).unwrap();
        file.write_at(&newer, 0).unwrap();
        let refused = "a framed file of another build: extent frame version 4: this build reads \
                       version 3 alone";
        let error = read_frame(&file, &extent_frame::NoKeys).err().unwrap();
        assert_eq!(error.to_string(), refused);
        let error = read_parts(&file, &extent_frame::NoKeys).err().unwrap();
        assert_eq!(error.to_string(), refused);

        let file = dir.create("torn", true).unwrap();
        file.write_at(&bytes[..bytes.len() - 1], 0).unwrap();
        assert!(read_frame(&file, &extent_frame::NoKeys).unwrap().is_none());
        assert!(read_parts(&file, &extent_frame::NoKeys).unwrap().is_none());
        let file = dir.create("whole", true).unwrap();
        file.write_at(&bytes, 0).unwrap();
        let (_, footer) = read_frame(&file, &extent_frame::NoKeys).unwrap().unwrap();
        assert_eq!(footer, b"footer");
    }

    /// cladefs: of the files kept open, the least lately read closes as one more opens past the
    /// limit, but for those reads use; and a file opened again meanwhile is not kept, but the one
    /// kept already (TASK-92.2).
    #[test]
    fn files_close_the_least_lately_read_first() {
        let (dir, made) = (MemDir::new(), std::cell::Cell::new(0));
        // A file of its own each time, opened anew.
        let framed = |key: u64| {
            made.set(made.get() + 1);
            let file = dir.create(&made.get().to_string(), true).unwrap();
            let bytes = extent_frame::framed(
                &[key as u8; 4096],
                &[],
                bucket_cell::testing::encrypting(bucket_cell::layout::test_cell(1)),
            );
            file.write_at(&bytes, 0).unwrap();
            Arc::new(Framed::new(
                Arc::new(file),
                Parts::of(&bytes, &extent_frame::NoKeys).unwrap(),
                unpacked_for(None),
            ))
        };
        let open = |files: &Files<u64, _>| {
            let mut open: Vec<u64> = files.files.keys().copied().collect();
            open.sort();
            open
        };
        let mut files = Files::new(2);
        files.insert(1, framed(1));
        files.insert(2, framed(2));
        files.get(1);
        files.insert(3, framed(3));
        assert_eq!(open(&files), [1, 3]);
        // 1, read last but for 3, is in use.
        let reading = files.get(1).unwrap().file.clone();
        files.get(3);
        files.insert(4, framed(4));
        assert_eq!(open(&files), [1, 4]);
        drop(reading);
        let again = framed(4);
        assert!(!Arc::ptr_eq(&files.insert(4, again.clone()), &again));
        files.insert(5, framed(5));
        assert_eq!(open(&files), [4, 5]);
    }

    /// A framed file read back from the host's disk is untrusted (AGENTS.md, "Trust boundaries"),
    /// its trailer above all, which says how long its tail is: `read_frame` reads the tail whole
    /// (`read_aligned(file, frame.stored_len, size - stored_len)`) before it checks a CRC or MAC, so a
    /// sparse file of 2 GiB, its trailer claiming a footer of all of it, has a cell's recovery
    /// (`wal::whole_footer`) allocate and read 2 GiB, a TiB as readily: the daemon of every tenant
    /// aborted. Board 9316 bounded the reads of descriptions, logs and local checkpoints
    /// (`dir::read_file`), not these. The file here refuses any read past a few MiB.
    #[test]
    fn tails_read_back_are_bounded_before_they_are_read() {
        const SIZE: u64 = 2 << 30;
        let real = extent_frame::framed(
            &[],
            &[],
            bucket_cell::testing::encrypting(bucket_cell::layout::test_cell(1)),
        );
        let mut trailer = real[real.len() - TRAILER as usize..].to_vec();
        // Its footer's length (the trailer's third u64): the whole file but its trailer.
        trailer[16..24].copy_from_slice(&(SIZE - TRAILER).to_le_bytes());
        struct Sparse(Vec<u8>);
        impl File for Sparse {
            fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
                assert!(buf.len() <= 4 << 20, "asked to read {} bytes at {offset}", buf.len());
                buf.fill(0);
                let at = SIZE - self.0.len() as u64;
                if offset + buf.len() as u64 == SIZE && offset <= at {
                    let from = (at - offset) as usize;
                    buf[from..].copy_from_slice(&self.0);
                }
                Ok(())
            }
            fn write_at(&self, _: &[u8], _: u64) -> io::Result<()> {
                unreachable!()
            }
            fn sync(&self) -> io::Result<()> {
                Ok(())
            }
            fn size(&self) -> io::Result<u64> {
                Ok(SIZE)
            }
        }
        let read = std::panic::catch_unwind(|| {
            read_frame(&Sparse(trailer), &extent_frame::NoKeys).map(drop).map_err(|e| e.to_string())
        });
        let read = read.map_err(|panic| {
            panic.downcast_ref::<String>().cloned().unwrap_or_else(|| "a panic".to_owned())
        });
        assert!(read.is_ok(), "{read:?}");
    }
}
