// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a closed segment's parts, read from its raw file and looked at on the framer's thread,
//! then packed on threads, each part in a buffer kept for the framings after, as are the
//! compressors (TASK-336): what a framing does with its data before it writes it
//! (`segments::frame_segment`). And a look at each part as the segment fills, once it is written
//! whole ([`see`], TASK-400), which its framing reads no more if it frames the segment in place.
//!
//! A framing read the whole of its data, 32 MiB, into one buffer taken afresh, every page faulted
//! in, 8,192 faults, and its packing threads took compressors afresh, their tables faulted in too.
//! On a host whose CPUs its VMs' vCPUs keep busy, a thread gets its share of them and no more: so
//! the faults, and the copying and looking on the framer's thread, took most of a framing's time,
//! up to half a second each of 0.8 s beside 28 spinning threads on the test host's 8 CPUs
//! (cell-bench framing); and on the test host's sandboxes run, its slow framings read for 2.5 s,
//! compressed for 2.3 s and wrote for 0.6 s of 5.3 s, 1.1 s of it waiting to run. Each part in a
//! buffer kept ([`Buffer`]), as are the packing threads' compressors, a framing faults nothing in.
//! Reading the parts on threads too took the VMs' CPUs from them:
//! dead-ends/framing-reads-on-threads.md.
//!
//! A framing read its segment's data seconds after the guest wrote it, the segment closing: on a
//! host short of memory, the long mode's 16 GiB at its limit, the host had let its pages go, clean
//! once written back behind the guest's writes (TASK-221), and the framing read them back from a
//! disk eight VMs and their bucket kept busy, 0.7-5.7 s (TASK-400). Most segments are framed in
//! place, their parts raw, whose framing needs no more of their data than each part's CRC and a
//! look at it: those a look ahead took, as each part was written whole, the page cache holding it
//! still, the framing has and reads not. A segment framed in a copy, which compresses, needs each
//! part packed: the look ahead packs it too, while the parts seen say the segment will be framed
//! so, and holds it packed in memory ([`crate::held`]), which its framing takes; a part let go of
//! meanwhile, the host's memory short, its framing reads back and packs, as before.
//!
//! cladefs: a cell's segments, encrypted, are looked at ahead and held as clear cells' were
//! (TASK-411.23, TASK-421): what a look sees of a part is its stored bytes' CRC and tag, the raw
//! file's XTS sectors, as a framing in place stores them ([`extent_frame::RawPart`]), and a look at
//! them decrypted; a part packed ahead is packed in the clear and held in memory, which holds
//! plaintext anyway (the extent cache, doc-16), and encrypted once its framing in a copy draws its
//! object's key ([`pack`]): so that no key is drawn before the framing, nor a part's nonce under it
//! used twice. Nothing of it reaches the disk in the clear.

use crate::dir::File;
use crate::held::{Hold, Pending};
use crate::raw::RawFile;
use crate::timings::runnable_ns;
use extent_frame::{ObjectKey, PART, PackedPart, PartPacker, RawPart};
use std::io;
#[cfg(not(madsim))]
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// cladefs: the most part buffers ([`Buffer`]) and compressors ([`PartPacker`]) kept for framings
/// to come: two segments' worth of parts, 64 MiB, and as many compressors. Taken afresh, each
/// framing's 32 MiB of buffers were faulted in page by page, 8,192 faults, and each thread's
/// compressor's tables too, every framing: as much of its reading's time as the copying (cell-bench
/// framing, perf stat on the test host). More framings at once than that take theirs afresh, and
/// keep them only while there is room.
const KEPT: usize = 2 * 32;

/// cladefs: what [`KEPT`] keeps, taken by framings and given back.
struct Pool<T> {
    kept: Mutex<Vec<T>>,
}

impl<T> Pool<T> {
    const fn new() -> Self {
        Self { kept: Mutex::new(Vec::new()) }
    }

    /// One kept, or `fresh`'s.
    fn take(&self, fresh: impl FnOnce() -> T) -> T {
        let kept = self.kept.lock().unwrap().pop();
        kept.unwrap_or_else(fresh)
    }

    /// `it`, kept if there is room.
    fn give(&self, it: T) {
        let mut kept = self.kept.lock().unwrap();
        if kept.len() < KEPT {
            kept.push(it);
        }
    }
}

// The process's pool of spare buffers: what it holds is no host's.
static BUFFERS: Pool<Vec<u8>> = Pool::new();
// The process's pool of spare packers: what it holds is no host's.
static PACKERS: Pool<PartPacker> = Pool::new();

// The process's framings' buffers taken and not given back yet: what it holds is no host's.
static IN_USE: AtomicU64 = AtomicU64::new(0);

/// cladefs: the bytes of the buffers framings hold now, reading segments' parts into them
/// (board 17698): what framings under way hold, the pool's ([`buffers_bytes`]) apart.
pub fn buffers_in_use_bytes() -> u64 {
    IN_USE.load(Ordering::Relaxed)
}

/// cladefs: total capacity in bytes of pooled framing scratch buffers currently held (board 6026).
pub fn buffers_bytes() -> u64 {
    BUFFERS.kept.lock().unwrap().iter().map(|buf| buf.capacity() as u64).sum()
}

/// cladefs: drops pooled framing scratch buffers until at most `target` bytes remain, returning
/// the bytes freed (board 6026).
pub fn evict_buffers_to(target: u64) -> u64 {
    let mut dropped = Vec::new();
    let freed = {
        let mut kept = BUFFERS.kept.lock().unwrap();
        let mut total: u64 = kept.iter().map(|buf| buf.capacity() as u64).sum();
        let before = total;
        while total > target {
            let Some(buf) = kept.pop() else { break };
            total -= buf.capacity() as u64;
            dropped.push(buf);
        }
        before - total
    };
    drop(dropped);
    freed
}

/// cladefs: the bytes of a part of a segment's data, read, in a buffer of a part's bytes kept for
/// the framings after it once it goes, if there is room ([`KEPT`]).
pub(crate) struct Buffer(Vec<u8>);

impl Buffer {
    /// One of `len` bytes, a part's at most.
    fn of(len: usize) -> Self {
        let mut bytes = BUFFERS.take(|| Vec::with_capacity(PART as usize));
        bytes.resize(len, 0);
        Self::holding(bytes)
    }

    /// One holding `bytes`, counted in use until it goes ([`buffers_in_use_bytes`]).
    fn holding(bytes: Vec<u8>) -> Self {
        IN_USE.fetch_add(bytes.capacity() as u64, Ordering::Relaxed);
        Self(bytes)
    }
}

impl std::ops::Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl std::fmt::Debug for Buffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Buffer({} bytes)", self.0.len())
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        IN_USE.fetch_sub(self.0.capacity() as u64, Ordering::Relaxed);
        BUFFERS.give(std::mem::take(&mut self.0));
    }
}

/// cladefs: what of a segment's data compressing its parts must save for it to be framed in a copy,
/// compressed, rather than in place, every part raw (`segments::frame_segment`, TASK-310): an
/// eighth. Writing the data again to save less of it, in the bucket and in the host's cache, costs
/// the host's disk more than it saves, on a disk VMs share with their bucket above all. Framed in
/// place only if none compressed, segments a guest's filesystem fills, a large file's data with its
/// metadata in a few of their parts, were all framed in copies but for a few.
pub(crate) const IN_PLACE_SAVING: u64 = 8;

/// cladefs: the bytes of each part of a segment's data its sample compresses ([`Look`]): an eighth,
/// its first, so that every part has its share sampled, spread over all of it (TASK-343).
pub(crate) const SAMPLE: usize = (PART / 8) as usize;

/// cladefs: the blocks of a segment's data [`Look`] finds zeros in, every one of them.
const ZERO_BLOCK: usize = 4096;

/// cladefs: a look at parts of a segment's data short of compressing them: their bytes, those of
/// their blocks of zeros, and of their samples, as they are and compressed (TASK-310).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Look {
    len: u64,
    zeros: u64,
    sampled: u64,
    packed: u64,
}

impl Look {
    /// A look at `part`, a part of a segment's data, its sample compressed by `packer`.
    pub fn at(part: &[u8], packer: &mut PartPacker) -> Self {
        let zeros = (part.chunks(ZERO_BLOCK))
            .filter(|block| block.iter().all(|&byte| byte == 0))
            .map(|block| block.len() as u64)
            .sum();
        let sample = &part[..part.len().min(SAMPLE)];
        let (sampled, packed) = (sample.len() as u64, packer.packed_len(sample));
        Self { len: part.len() as u64, zeros, sampled, packed }
    }

    /// The look at these parts and `other`'s.
    pub fn plus(self, other: Self) -> Self {
        Self {
            len: self.len + other.len,
            zeros: self.zeros + other.zeros,
            sampled: self.sampled + other.sampled,
            packed: self.packed + other.packed,
        }
    }

    /// Whether the parts looked at, a segment's data, save too little compressed for a framing in
    /// a copy: their blocks of zeros under half of what a copy must save ([`IN_PLACE_SAVING`]),
    /// and their samples compressing by under that too; what a segment of a large file's data,
    /// which doesn't compress, holds. One saving more, or near the bound, is compressed whole to
    /// tell (TASK-310).
    ///
    /// The zeros counted exactly, as the cell writes them of its own: an extent's holes, sealed in
    /// one run with it, which no guest's write wrote, nor a tenant's disk admitted (TASK-94).
    /// Sampled a part in eight, 1 MiB each, the first part alone of a segment under 9 MiB, the
    /// sample took a segment of a hostile VM process's 3 MiB of noise, then 2.6 MB of its extents'
    /// holes, for one that saves nothing: framed in place, raw, the holes took its tenant's disk
    /// past its limit by what a copy, compressed, takes none of (TASK-343, Hunt run 42949975683).
    pub fn saves_little(&self) -> bool {
        if self.zeros >= self.len / (2 * IN_PLACE_SAVING) {
            return false;
        }
        self.sampled - self.packed < self.sampled / (2 * IN_PLACE_SAVING)
    }
}

/// cladefs: what a look at a part of a segment's data that may be framed in place saw of it: its
/// bytes as stored, as a raw part's, their CRC and, of an encrypted raw file's sectors, their tag
/// (TASK-411.23); and a look at its data (TASK-310).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    pub part: RawPart,
    pub look: Look,
}

/// cladefs: part `part` of a segment's data, of `len` bytes, read from its raw file `raw` through
/// the host's page cache, as stored, then decrypted, if encrypted; and, if `seen`, what a look at
/// it sees, its sample compressed by `packer`: its stored bytes as a framing in place stores them,
/// the raw file's sectors, and its data (TASK-411.23).
fn read_seen<F: File>(
    raw: &RawFile<F>,
    (part, len): (u64, u64),
    seen: bool,
    packer: &mut PartPacker,
) -> io::Result<(Buffer, Seen)> {
    let mut data = Buffer::of(len as usize);
    let at = part * PART;
    if !seen {
        raw.read_at(&mut data, at)?;
        return Ok((data, Seen::default()));
    }
    raw.file().read_at(&mut data, at)?;
    let stored = RawPart::of(part, &data, raw.sectors());
    raw.decrypt(at, &mut data);
    let look = Look::at(&data, packer);
    Ok((data, Seen { part: stored, look }))
}

/// cladefs: part `part` of an ephemeral segment's data, of `len` bytes, read as stored for its
/// in-place `RawPart` CRC/tag alone: ephemeral segments always frame in place as
/// `Encryption::Sectors` (board 6905), so neither decryption nor compression sampling is needed
/// (board 11365).
fn read_seen_raw<F: File>(raw: &RawFile<F>, (part, len): (u64, u64)) -> io::Result<(Buffer, Seen)> {
    let mut data = Buffer::of(len as usize);
    let at = part * PART;
    raw.file().read_at(&mut data, at)?;
    let stored = RawPart::of(part, &data, raw.sectors());
    Ok((data, Seen { part: stored, look: Look::default() }))
}

/// cladefs: what a look ahead at a part of a segment's data took of it, as the segment filled
/// ([`see`], TASK-400): what it saw, and the part packed, held, if its segment looked as if it
/// would be framed in a copy then.
#[derive(Debug)]
pub(crate) struct Looked {
    pub seen: Seen,
    pub held: Option<Hold>,
}

/// cladefs: a part of a segment's data packed ([`PartPacker::pack`]), as a framing in a copy stores
/// it: compressed (or encrypted, framing), or raw, then its bytes in `raw` if they are held with it
/// ([`see`]).
#[derive(Debug)]
pub(crate) struct Stored {
    pub part: PackedPart,
    pub raw: Option<Buffer>,
}

impl Stored {
    /// The bytes of memory it takes.
    pub fn bytes(&self) -> u64 {
        let raw = self.raw.as_ref().map(|raw| raw.0.capacity());
        (self.part.stored_capacity() + raw.unwrap_or(0)) as u64
    }
}

#[cfg(any(test, feature = "testing"))]
impl Stored {
    /// For the tests of what holds parts: one taking `bytes` bytes of memory, of no part's data.
    pub(crate) fn of_bytes(bytes: usize) -> Self {
        let part = PartPacker::new().compress(0, &[]);
        Self { part, raw: Some(Buffer::holding(vec![0; bytes])) }
    }
}

/// cladefs: a look ahead at part `part` of an ephemeral segment's data, whole, in its raw file
/// `raw` (board 11365): computes its `RawPart` CRC/tag while the part is still hot in the cell's
/// page cache, without decrypting, sampling, or holding packed buffers, so closing the segment
/// frames in place with zero read-back of completed parts.
pub(crate) fn see_raw<F: File>(raw: &RawFile<F>, part: u64) -> io::Result<Seen> {
    let (_, seen) = read_seen_raw(raw, (part, PART))?;
    SEEN_AHEAD.fetch_add(PART, Ordering::Relaxed);
    Ok(seen)
}

/// cladefs: what a raw-only look at part `part` sees, for audit checks of [`read_raw`].
#[cfg(any(test, feature = "audit"))]
fn seen_again_raw<F: File>(raw: &RawFile<F>, part: u64) -> io::Result<Seen> {
    Ok(read_seen_raw(raw, (part, PART))?.1)
}

/// cladefs: the parts of an ephemeral segment framed in place (`board 6905`, `board 11365`): uses
/// each part's `RawPart` from `ahead` without reading it from disk, and reads only un-seen parts
/// (e.g. a trailing partial part) as raw stored bytes.
pub(crate) fn read_raw<F: File>(
    raw: &RawFile<F>,
    len: u64,
    ahead: Vec<Option<Looked>>,
) -> io::Result<Vec<Read>> {
    let mut ahead = ahead.into_iter();
    (0..len.div_ceil(PART))
        .map(|part| {
            let part_len = (len - part * PART).min(PART);
            if let Some(Looked { seen, held }) = ahead.next().flatten() {
                #[cfg(any(test, feature = "audit"))]
                assert_eq!(
                    seen_again_raw(raw, part)?,
                    seen,
                    "ephemeral part {part}, seen ahead, changed since"
                );
                return Ok(Read { data: None, packed: None, held, seen, len: part_len });
            }
            let (data, seen) = read_seen_raw(raw, (part, part_len))?;
            Ok(Read { data: Some(data), packed: None, held: None, seen, len: part_len })
        })
        .collect()
}

/// cladefs: a look ahead at part `part` of a segment's data, whole, in its raw file `raw`, as the
/// segment fills ([`look_ahead`]), and the part packed then and there ([`stored`]), if it is to be:
/// as the cell's framer packs it on a directory whose I/O is its callers' alone.
pub(crate) fn see<F: File>(
    raw: &RawFile<F>,
    part: u64,
    before: Look,
) -> io::Result<(Seen, Option<Stored>)> {
    let (seen, data) = look_ahead(raw, part, before)?;
    let packed = data.map(|data| {
        let mut packer = PACKERS.take(PartPacker::new);
        let packed = stored(part, data, &mut packer);
        PACKERS.give(packer);
        packed
    });
    Ok((seen, packed))
}

/// cladefs: a look ahead at part `part` of a segment's data, whole, in its raw file `raw`, as the
/// segment fills ([`Seen`], TASK-400), on the framer's thread, in order with the framings: read
/// through the host's page cache, which holds it, just written, still, and looked at. Its bytes
/// change no more: the writes to a segment write each of its bytes once, and the part is whole once
/// the last write to it ended. And its bytes, to pack ahead ([`pack_ahead`]), if `before`, the look
/// at the segment's parts seen before it, with this one's, doesn't say the segment will be framed
/// in place ([`Look::saves_little`]): so that its framing in a copy reads it no more, the part held
/// ([`crate::held`]). cladefs: what it sees of an encrypted raw file's part, its stored bytes' CRC
/// and tag, and a look at them decrypted; and its bytes decrypted, to pack ahead in the clear, held
/// in memory alone (TASK-411.23, TASK-421).
pub(crate) fn look_ahead<F: File>(
    raw: &RawFile<F>,
    part: u64,
    before: Look,
) -> io::Result<(Seen, Option<Buffer>)> {
    let mut packer = PACKERS.take(PartPacker::new);
    let seen = read_seen(raw, (part, PART), true, &mut packer);
    PACKERS.give(packer);
    let (data, seen) = seen?;
    SEEN_AHEAD.fetch_add(PART, Ordering::Relaxed);
    let packs = !before.plus(seen.look).saves_little();
    Ok((seen, packs.then_some(data)))
}

/// cladefs: `data`, part `index` of a segment's data, compressed alone by `packer`, as a framing in
/// a copy compresses it before it encrypts it ([`pack`], TASK-421): holding only what of the buffer
/// compressing took the compressed bytes need, or raw, its bytes kept.
fn stored(index: u64, data: Buffer, packer: &mut PartPacker) -> Stored {
    let mut part = packer.compress(index, &data);
    let raw = match part.stored_bytes() {
        // What it holds of the buffer compressing took, a part's room.
        Some(_) => {
            part.shrink_to_fit();
            None
        }
        None => Some(data),
    };
    Stored { part, raw }
}

/// cladefs: how many threads pack parts ahead ([`pack_ahead`]), the process's cells': at the host's
/// lowest priority, so that they take only what CPU nothing else wants.
#[cfg(not(madsim))]
const PACKING_AHEAD: usize = 2;

/// cladefs: the most parts waiting to be packed ahead, a MiB each: past them, the packing is too
/// far behind for a part's framing to find it packed, and it skips them ([`Pending::skip`]).
#[cfg(not(madsim))]
const WAITING_MOST: usize = 64;

/// cladefs: the parts waiting to be packed ahead, and the threads packing them, started as there
/// are parts for them, and kept for the process's life.
#[cfg(not(madsim))]
struct Ahead {
    waiting: Mutex<(std::collections::VecDeque<Waiting>, usize)>,
    ready: Condvar,
}

/// cladefs: a part waiting to be packed ahead ([`pack_ahead`]): its index in its segment, which its
/// packing takes (`PartPacker::pack`, TASK-411.2), its bytes, and where it is to be held.
#[cfg(not(madsim))]
type Waiting = (u64, Buffer, Pending);

#[cfg(not(madsim))]
/// cladefs: outside the simulation (`pack_ahead` skips under madsim): background low-priority
/// pack-ahead queue shared by the process's idle worker threads.
static AHEAD: std::sync::LazyLock<Ahead> = std::sync::LazyLock::new(|| Ahead {
    waiting: Mutex::new((std::collections::VecDeque::new(), 0)),
    ready: Condvar::new(),
});

/// cladefs: packs `data`, part `part` of a segment's data a look ahead took ([`look_ahead`]), on a
/// thread of [`PACKING_AHEAD`], at the host's lowest priority, and holds it as `pending` says, if
/// it is still to be held then: off the framer's thread, so that a look ahead starved of CPU, the
/// host's vCPUs and flushes taking it, leaves its parts unheld, which their framings read and pack,
/// at their own priority, and holds up no framing. Packing ahead on the framer's thread, then on
/// threads of the framer's priority, all the host's CPUs' worth, while the guests wrote and
/// committed, took from the daemon's flushes (sandboxes short mode: durable lag within 50 ms down
/// by 10-30 versions). Skipped, if too many wait already ([`WAITING_MOST`]).
pub(crate) fn pack_ahead(part: u64, data: Buffer, pending: Pending) {
    // cladefs: none under madsim, which runs one thread: the framing packs them (doc-24).
    #[cfg(madsim)]
    {
        let _ = (part, data);
        pending.skip();
    }
    #[cfg(not(madsim))]
    {
        let mut waiting = AHEAD.waiting.lock().unwrap();
        if waiting.0.len() >= WAITING_MOST {
            drop(waiting);
            pending.skip();
            return;
        }
        waiting.0.push_back((part, data, pending));
        if waiting.1 < PACKING_AHEAD {
            match spawn_packer() {
                Ok(_) => waiting.1 += 1,
                Err(err) if waiting.1 == 0 => {
                    log::warn!("extent store: a thread to pack parts ahead: {err}");
                    let refused: Vec<_> = waiting.0.drain(..).collect();
                    drop(waiting);
                    refused.into_iter().for_each(|(_, _, pending)| pending.skip());
                    return;
                }
                // Packers run already: they take it.
                Err(_) => {}
            }
        }
        AHEAD.ready.notify_one();
    }
}

/// cladefs: starts a thread packing parts ahead ([`packing`]), which the caller counts.
#[cfg(not(madsim))]
fn spawn_packer() -> io::Result<()> {
    // cladefs: no thread to be had, as under a limit of the process's threads, as a test has it.
    fail::fail_point!("framing::spawn_packer", |_| Err(io::Error::from_raw_os_error(libc::EAGAIN)));
    std::thread::Builder::new().name("store packing ahead".into()).spawn(packing)?;
    Ok(())
}

/// cladefs: a thread packing parts ahead ([`pack_ahead`]), as they wait, for the process's life.
#[cfg(not(madsim))]
fn packing() {
    let _replaced = Packer;
    lowest_priority();
    let mut packer = PartPacker::new();
    loop {
        let (part, data, pending) = {
            let mut waiting = AHEAD.waiting.lock().unwrap();
            loop {
                if let Some(next) = waiting.0.pop_front() {
                    break next;
                }
                waiting = AHEAD.ready.wait(waiting).unwrap();
            }
        };
        // cladefs: a bug's panic packing the part, as a test has it (board 9414).
        fail::fail_point!("framing::packing_ahead");
        if pending.wanted() {
            pending.fill(stored(part, data, &mut packer));
        }
    }
}

/// cladefs: a thread packing parts ahead, which only a panic ends: replaced as it ends, counted
/// among [`PACKING_AHEAD`] still, or, if none can start, counted no more, so that the next part
/// starts one (board 9414). The part it packed, its `Pending` dropped, its framing packs. Before,
/// it went counted: two panics, and nothing packed ahead again, the parts waiting held for good,
/// [`WAITING_MOST`] MiB of them.
#[cfg(not(madsim))]
struct Packer;

#[cfg(not(madsim))]
impl Drop for Packer {
    fn drop(&mut self) {
        // Its panic said, as the process's hook says it; whatever lock it held let go of: what the
        // queue holds is whole at every step.
        AHEAD.waiting.clear_poison();
        let mut waiting = AHEAD.waiting.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        log::error!("extent store: a thread packing parts ahead panicked: another in its place");
        if let Err(err) = spawn_packer() {
            log::warn!("extent store: a thread to pack parts ahead: {err}");
            waiting.1 -= 1;
            // None left to take them, nor to be started by the next part, the queue full: those
            // waiting skipped, their framings packing them, as when none could start at all.
            if waiting.1 == 0 {
                let refused: Vec<_> = waiting.0.drain(..).collect();
                drop(waiting);
                refused.into_iter().for_each(|(_, _, pending)| pending.skip());
            }
        }
    }
}

/// cladefs: has the calling thread run at the host's lowest priority: Linux's idle scheduling
/// class, which runs it only on CPUs nothing else wants, or else its lowest niceness; macOS's
/// background band. Logged if refused: it runs at its priority then.
#[cfg(not(madsim))]
fn lowest_priority() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: all zeros is a sched_param of priority 0, the idle class's only (musl's has
        // fields of its own, which zeros leave unused); then sets the calling thread's scheduling
        // class (0: the calling thread).
        let set = unsafe {
            let param: libc::sched_param = std::mem::zeroed();
            libc::sched_setscheduler(0, libc::SCHED_IDLE, &param)
        };
        if set == 0 {
            return;
        }
        // SAFETY: sets the calling thread's niceness: Linux's are a thread's, by its ID.
        let set = unsafe {
            let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
            libc::setpriority(libc::PRIO_PROCESS, tid, 19)
        };
        if set != 0 {
            log::warn!(
                "extent store: packing ahead at its priority: {}",
                io::Error::last_os_error()
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: moves the calling thread into the background band (0: the calling thread).
        if unsafe { libc::setpriority(libc::PRIO_DARWIN_THREAD, 0, libc::PRIO_DARWIN_BG) } != 0 {
            log::warn!(
                "extent store: packing ahead at its priority: {}",
                io::Error::last_os_error()
            );
        }
    }
}

/// cladefs: what a look at part `part` of a segment's data, whole, in its raw file `raw`, sees:
/// what a look ahead at it saw, if it changed not since.
#[cfg(any(test, feature = "audit"))]
fn seen_again<F: File>(raw: &RawFile<F>, part: u64) -> io::Result<Seen> {
    let mut packer = PACKERS.take(PartPacker::new);
    let seen = read_seen(raw, (part, PART), true, &mut packer);
    PACKERS.give(packer);
    Ok(seen?.1)
}

/// cladefs: the bytes of segments' parts [`see`] read, this process's cells'.
static SEEN_AHEAD: AtomicU64 = AtomicU64::new(0);

/// cladefs: the bytes of segments' parts looks ahead read since this process started ([`see`]).
pub(crate) fn seen_ahead() -> u64 {
    SEEN_AHEAD.load(Ordering::Relaxed)
}

/// cladefs: a part of a segment's data, being framed ([`read`]), of `len` bytes: its bytes, once
/// read, each in a buffer of its own ([`Buffer`]); packed, once it is, ahead or framing; held, if a
/// look ahead packed it, until the framing takes it ([`fill`]); and if its segment may be framed in
/// place, what a look at it saw, ahead or not.
pub(crate) struct Read {
    pub data: Option<Buffer>,
    pub packed: Option<Stored>,
    pub held: Option<Hold>,
    pub seen: Seen,
    pub len: u64,
}

impl Read {
    /// Its bytes, read.
    pub fn data(&self) -> &[u8] {
        self.data.as_deref().expect("a part's bytes, read")
    }

    /// Its bytes as a framing in a copy stores them, packed ([`pack`]), and how.
    pub fn stored(&self) -> (&[u8], &PackedPart) {
        let packed = self.packed.as_ref().expect("a part packed");
        let raw = || packed.raw.as_deref().unwrap_or_else(|| self.data());
        (packed.part.stored_bytes().unwrap_or_else(raw), &packed.part)
    }
}

/// cladefs: the parts of the `len` bytes of a segment's data its raw file `raw` holds, on the
/// calling thread; and, if `in_place`, the segment may be framed in place, what a look at each saw:
/// of those `ahead` saw, ahead ([`see`]), that, their bytes not read; of the others, a look at
/// their bytes, read. Those packed ahead, held, it reads not either way. Those whose bytes it
/// didn't read [`fill`] packs or reads, if the framing needs them. cladefs: the bytes read are the
/// data, decrypted if encrypted; what is seen of them, their stored bytes' and their data's
/// ([`read_seen`], TASK-411.23).
pub(crate) fn read<F: File>(
    raw: &RawFile<F>,
    len: u64,
    in_place: bool,
    ahead: Vec<Option<Looked>>,
) -> io::Result<Vec<Read>> {
    let mut packer = PACKERS.take(PartPacker::new);
    let mut ahead = ahead.into_iter();
    let parts = (0..len.div_ceil(PART)).map(|part| {
        let part_len = (len - part * PART).min(PART);
        let looked = ahead.next().flatten().filter(|looked| in_place || looked.held.is_some());
        if let Some(Looked { seen, held }) = looked {
            let seen = match in_place {
                true => {
                    // Its bytes as they were seen: else a look ahead raced a write to it.
                    #[cfg(any(test, feature = "audit"))]
                    assert_eq!(
                        seen_again(raw, part)?,
                        seen,
                        "part {part}, seen ahead, changed since"
                    );
                    seen
                }
                false => Seen::default(),
            };
            return Ok(Read { data: None, packed: None, held, seen, len: part_len });
        }
        let (data, seen) = read_seen(raw, (part, part_len), in_place, &mut packer)?;
        Ok(Read { data: Some(data), packed: None, held: None, seen, len: part_len })
    });
    let parts = parts.collect();
    PACKERS.give(packer);
    parts
}

/// cladefs: for a framing in a copy, which packs all of `parts`, of the `len` bytes of a segment's
/// data its raw file `raw` holds, those [`read`] didn't read: each held, packed ahead, taken; the
/// others, those not packed ahead, or let go of since, read.
pub(crate) fn fill<F: File>(raw: &RawFile<F>, len: u64, parts: &mut [Read]) -> io::Result<()> {
    for (part, read) in (0..).zip(parts) {
        if read.data.is_some() || read.packed.is_some() {
            continue;
        }
        match read.held.take().and_then(Hold::take) {
            Some(packed) => {
                // As the part is now, packed: else a look ahead raced a write to it.
                #[cfg(any(test, feature = "audit"))]
                {
                    let data = read_part(raw, len, part)?;
                    let mut packer = PACKERS.take(PartPacker::new);
                    let again = packer.compress(part, &data);
                    PACKERS.give(packer);
                    assert_eq!(again, packed.part, "part {part}, packed ahead, changed since");
                    let raw = packed.raw.as_deref();
                    assert!(raw.is_none_or(|raw| raw == &data[..]), "part {part}, held raw");
                }
                read.packed = Some(packed);
            }
            None => read.data = Some(read_part(raw, len, part)?),
        }
    }
    Ok(())
}

/// cladefs: part `part` of the `len` bytes of a segment's data its raw file `raw` holds, read,
/// decrypted if encrypted.
fn read_part<F: File>(raw: &RawFile<F>, len: u64, part: u64) -> io::Result<Buffer> {
    let at = part * PART;
    let mut data = Buffer::of((len - at).min(PART) as usize);
    raw.read_at(&mut data, at)?;
    Ok(data)
}

/// cladefs: packs `parts`, a segment's data, read ([`read`], [`fill`]), on threads
/// ([`on_threads`]), encrypted under `key`, its framed file's (TASK-411.2); and returns the longest
/// any thread waited to run, in nanoseconds. Those packed ahead, held, compressed alone, are
/// encrypted here under its key, drawn as its framing began, as packing them here would (TASK-421).
pub(crate) fn pack(parts: &mut [Read], key: &ObjectKey) -> u64 {
    let (packed, waited) = {
        let parts = &*parts;
        on_threads(parts.len(), |index, packer| {
            let read = &parts[index];
            Ok(match &read.packed {
                None => packer.pack(index as u64, read.data(), key),
                Some(_) => {
                    let (stored, held) = read.stored();
                    held.encrypted(read.len, stored, key)
                }
            })
        })
    };
    for (at, part) in packed.expect("packing fails not").into_iter().enumerate() {
        parts[at].packed = Some(Stored { part, raw: None });
    }
    waited
}

/// cladefs: packs `parts`, an own extent's data chunk starting at part index `first`, under `key`:
/// on the bounded pool (`on_threads`) when `concurrent` is true and there are multiple parts, or
/// inline on the calling thread with zero spawned threads when `concurrent` is false (board 11683).
pub(crate) fn pack_parts(
    first: u64,
    parts: &[&[u8]],
    key: &ObjectKey,
    concurrent: bool,
) -> Vec<extent_frame::PackedPart> {
    if !concurrent || parts.len() <= 1 {
        let mut packer = PACKERS.take(PartPacker::new);
        let packed =
            parts.iter().zip(first..).map(|(part, index)| packer.pack(index, part, key)).collect();
        PACKERS.give(packer);
        return packed;
    }
    let (packed, _) = on_threads(parts.len(), |index, packer| {
        Ok(packer.pack(first + index as u64, parts[index], key))
    });
    packed.expect("packing fails not")
}

/// cladefs: `each` of `count` parts, on as many threads as the host has CPUs for this process, but
/// no more than there are parts: the caller's, and those of the pool's free (`crate::pool`, board
/// 2944), each taking the next run of parts as it is done with one, with a packer of its own, kept
/// for the threads after ([`KEPT`]): their results, in order, or the first error; and the longest
/// any of the threads waited to run, runnable, in nanoseconds ([`runnable_ns`]). On the calling
/// thread alone, if one is all it takes, or no other is free.
fn on_threads<T: Send>(
    count: usize,
    each: impl Fn(usize, &mut PartPacker) -> io::Result<T> + Sync,
) -> (io::Result<Vec<T>>, u64) {
    let threads = std::thread::available_parallelism().map_or(1, |threads| threads.get());
    let per = count.div_ceil(threads.min(count).max(1));
    let runs = count.div_ceil(per.max(1));
    // Each run's results, as its thread gives them, by the run.
    let done: crate::sync::Mutex<Vec<Option<io::Result<Vec<T>>>>> =
        crate::sync::Mutex::new((0..runs).map(|_| None).collect());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let taking = || {
        let since = runnable_ns();
        let mut packer = PACKERS.take(PartPacker::new);
        loop {
            let run = next.fetch_add(1, Ordering::Relaxed);
            if run >= runs {
                break;
            }
            let parts = run * per..((run + 1) * per).min(count);
            let ran: io::Result<Vec<T>> = parts.map(|part| each(part, &mut packer)).collect();
            done.lock().unwrap()[run] = Some(ran);
        }
        PACKERS.give(packer);
        runnable_ns().saturating_sub(since)
    };
    let (mine, theirs) = crate::pool::help(runs.saturating_sub(1), &taking, &taking);
    let waited = theirs.into_iter().fold(mine, u64::max);
    let mut all = Vec::with_capacity(count);
    for ran in done.into_inner().unwrap() {
        match ran.expect("every run taken") {
            Ok(ran) => all.extend(ran),
            Err(error) => return (Err(error), waited),
        }
    }
    (Ok(all), waited)
}
