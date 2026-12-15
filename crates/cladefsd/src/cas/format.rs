// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the CAS's formats (board 15894), on the host's disk and in the bucket under the CAS
//! prefix: packs of blobs, the tables at their ends, the index manifests listing many packs'
//! tables, and the wrapper of an action's result. A rebuildable cache, outside doc-28's frozen
//! families (hotbed question 682): every blob in it is named by its SHA-256,
//! which every reader checks, and one lost is a miss its caller puts again. Each format names its
//! version, and a reader refuses every other, as an unfrozen format's does.
//!
//! **A pack** is records, then its table, then its trailer. A record is a [`HEADER`] of 64 bytes
//! saying the blob's SHA-256, its length, how its bytes are stored (raw, or compressed by zstd
//! alone) and how many, and the CRC32C of the stored bytes; then those bytes. A pack is written on
//! the host's disk record by record as blobs come ([`Record`]), so that a crash leaves records whole
//! up to the first torn one, which recovery reads up to; closed, its [`Table`] is appended: an
//! [`ENTRY`] of 64 bytes per record (the blob's SHA-256, where its stored bytes are, how many, how
//! long the blob is, its encoding and their CRC), then a [`TRAILER`] of 32 bytes (where the table
//! starts, its entries, its CRC, the format's version, the trailer's CRC, and [`PACK_MAGIC`]). The
//! file closed is the object uploaded, byte for byte: a reader of the bucket reads a pack's suffix
//! for its table, then the range of a blob's stored bytes alone.
//!
//! **An index manifest** lists packs' tables, so that a host starting reads one object for many
//! packs: [`MANIFEST_MAGIC`], its version, then per pack its key and its table's entries, then a
//! CRC32C of all of it.
//!
//! **An action's result** in the bucket is wrapped with where its outputs are: [`AC_MAGIC`], its
//! version, the result, then per output its SHA-256, length, and pack location; then a CRC32C.
//!
//! Every decoder here reads bytes from outside the process (the host's disk read back, the bucket,
//! a peer): through [`Cursor`], checked, each bound by this module's limits, never by what a length
//! field fits in (AGENTS.md, Trust boundaries).

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use local_cell::untrusted::Cursor;
use std::sync::Arc;

/// The length of a SHA-256.
pub const SHA_LEN: usize = 32;

/// A blob's name: its SHA-256.
pub type Sha = [u8; SHA_LEN];

/// Maximum blob/batch size carried in a single unary `BatchPutBlobs` / `BatchGetBlobs` call or
/// multi-digest `CasRead` response, under the 64 MiB gRPC message cap with room for metadata.
pub(crate) const MAX_UNARY_BLOB: u64 = 48 << 20;

/// Maximum streamed chunk payload size on `PutBlob`, `GetBlob`, and `CasRead` (1 MiB, matching
/// `bucket_cell::direct`'s thread-local bounce buffer; board 15908, hotbed question 710).
pub(crate) const STREAM_CHUNK: usize = 1 << 20;

/// The largest blob kept (4 GiB, streamed via `PutBlob`/`GetBlob`/`CasRead` without ever holding
/// the blob whole in memory; board 15908).
pub const MAX_BLOB: u64 = 4 << 30;

/// A record's header's bytes.
pub const HEADER: u64 = 64;

/// A table entry's bytes.
pub const ENTRY: u64 = 64;

/// A pack's trailer's bytes.
pub const TRAILER: u64 = 32;

/// What begins a record.
const RECORD_MAGIC: [u8; 4] = *b"CASR";

/// What ends a pack.
pub const PACK_MAGIC: [u8; 8] = *b"cladecas";

/// What begins an index manifest.
pub const MANIFEST_MAGIC: [u8; 8] = *b"cladeidx";

/// What begins an action's result's wrapper.
pub const AC_MAGIC: [u8; 8] = *b"cladeact";

/// The version of every format here this build writes, and the only one it reads.
pub const VERSION: u32 = 1;

/// The most records a pack holds: a pack is closed at 16 MiB of blobs, its smallest blobs empty;
/// past this, a table read is refused before it is held.
pub(crate) const MAX_ENTRIES: u64 = 1 << 20;

/// The most packs one manifest lists, and entries in all: what the uploader writes in one
/// ([`super::upload`]), so that what a reader holds of one is bounded by [`MAX_MANIFEST_BYTES`].
pub(crate) const MAX_MANIFEST_PACKS: u64 = 1 << 12;
pub(crate) const MAX_MANIFEST_ENTRIES: u64 = 1 << 20;

/// The largest pack: room for one [`MAX_BLOB`] standalone record plus its header, table entry,
/// and trailer (board 15908).
pub const MAX_PACK: u64 = MAX_BLOB + HEADER + ENTRY + TRAILER;

/// The longest key a manifest or an action's wrapper names.
pub(crate) const MAX_KEY: usize = 512;

/// What a pack's key holds past the CAS's prefix: `packs/<yyyymmdd>/<32 hex>.pack`.
pub(crate) const PACK_KEY_TAIL: usize = "packs/".len() + 8 + 1 + 32 + ".pack".len();

// The longest prefix `[cas]` takes leaves its packs' keys within what this module's decoders read
// (review 501 finding 3173): a writer's own manifests and actions' wrappers read back.
const _: () = assert!(cladefs_config::CasConfig::MAX_PREFIX + PACK_KEY_TAIL <= MAX_KEY);

/// The largest action result kept.
pub(crate) const MAX_RESULT: u64 = 8 << 20;

/// The most outputs an action's result names.
pub(crate) const MAX_OUTPUTS: u64 = 1 << 16;

/// A key's bytes as a manifest or an action's wrapper writes it: its length, then it.
const KEYED: u64 = 2 + MAX_KEY as u64;

/// The largest index manifest read: its magic, version and count, each pack's key and count, every
/// entry, its CRC. What a reader of the bucket reads of one at most, whatever the object is
/// (review 501 finding 3157).
pub(crate) const MAX_MANIFEST_BYTES: u64 =
    8 + 4 + 4 + MAX_MANIFEST_PACKS * (KEYED + 4) + MAX_MANIFEST_ENTRIES * ENTRY + 4;

/// The largest action result's wrapper read: its magic, version, result, and each output's
/// SHA-256, length, key and entry, then its CRC.
pub(crate) const MAX_ACTION_BYTES: u64 =
    8 + 4 + 4 + MAX_RESULT + 4 + MAX_OUTPUTS * (SHA_LEN as u64 + 8 + KEYED + ENTRY) + 4;

/// How a blob's bytes are stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encoding {
    /// As they are.
    Raw,
    /// Compressed by zstd, one frame of their own.
    Zstd,
}

impl Encoding {
    pub fn code(self) -> u8 {
        match self {
            Self::Raw => 0,
            Self::Zstd => 1,
        }
    }

    pub fn of(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Raw),
            1 => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// Why bytes read are not what a format says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Corrupt {
    what: &'static str,
    why: String,
}

impl std::fmt::Display for Corrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "corrupt CAS {}: {}", self.what, self.why)
    }
}

impl std::error::Error for Corrupt {}

fn corrupt(what: &'static str, why: impl Into<String>) -> Corrupt {
    Corrupt { what, why: why.into() }
}

/// The CRC32C of `bytes`, as extent frames' are.
pub fn crc(bytes: &[u8]) -> u32 {
    extent_frame::crc(bytes)
}

/// The SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> Sha {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// A SHA-256 in hex, as keys and logs name it.
pub(crate) fn hex(sha: &Sha) -> String {
    use std::fmt::Write as _;
    sha.iter().fold(String::with_capacity(64), |mut out, byte| {
        // Writing to a String never fails.
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Where a blob's stored bytes are in a pack, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stored {
    /// Where they start.
    pub offset: u64,
    /// How many.
    pub len: u64,
    /// The blob's length, once unpacked.
    pub raw_len: u64,
    /// How they are stored.
    pub encoding: Encoding,
    /// Their CRC32C.
    pub crc: u32,
}

impl Stored {
    /// Whether `len` stored bytes may be of a blob of `raw_len` so encoded, as this module writes:
    /// raw, alike (up to `MAX_BLOB`); compressed, strictly smaller and bounded by `MAX_UNARY_BLOB`
    /// so `zstd::bulk::decompress` never allocates past 48 MiB (review 861 #5043).
    fn plausible(len: u64, raw_len: u64, encoding: Encoding) -> bool {
        match encoding {
            Encoding::Raw => raw_len <= MAX_BLOB && len == raw_len,
            Encoding::Zstd => raw_len <= MAX_UNARY_BLOB && len < raw_len,
        }
    }

    /// The place a peer says a blob of `raw_len` bytes is stored at, `len` bytes at `offset` of a
    /// pack, so `encoding`, of CRC `crc`: checked to be one a pack may hold.
    pub fn checked(
        offset: u64,
        len: u64,
        raw_len: u64,
        encoding: Encoding,
        crc: u32,
    ) -> Result<Self, Corrupt> {
        if !Self::plausible(len, raw_len, encoding) {
            return Err(corrupt("location", format!("{len} bytes stored of {raw_len}")));
        }
        let end = offset.checked_add(len).ok_or_else(|| corrupt("location", "past a u64"))?;
        if offset < HEADER || end > MAX_PACK {
            return Err(corrupt("location", format!("{offset}..{end} in no pack")));
        }
        Ok(Self { offset, len, raw_len, encoding, crc })
    }

    /// The blob these bytes, read from where this says, hold, checked: their CRC, then, unpacked,
    /// its length and SHA-256 `sha`. Its bytes come from outside the process.
    pub fn unpack(&self, sha: &Sha, stored: &[u8]) -> Result<Vec<u8>, Corrupt> {
        // An unrepresentable length also fails the size check.
        if u64::try_from(stored.len()).ok() != Some(self.len) {
            return Err(corrupt(
                "blob",
                format!("{} bytes stored, not {}", stored.len(), self.len),
            ));
        }
        if crc(stored) != self.crc {
            return Err(corrupt("blob", "its stored bytes fail their CRC"));
        }
        let raw = match self.encoding {
            Encoding::Raw => stored.to_vec(),
            Encoding::Zstd => {
                if self.raw_len > MAX_UNARY_BLOB {
                    return Err(corrupt("blob", "compressed blob exceeds MAX_UNARY_BLOB"));
                }
                let most =
                    usize::try_from(self.raw_len).map_err(|_| corrupt("blob", "too long"))?;
                zstd::bulk::decompress(stored, most)
                    .map_err(|err| corrupt("blob", format!("decompressing: {err}")))?
            }
        };
        // An unrepresentable length also fails the size check.
        if u64::try_from(raw.len()).ok() != Some(self.raw_len) {
            return Err(corrupt("blob", format!("{} bytes, not {}", raw.len(), self.raw_len)));
        }
        if sha256(&raw) != *sha {
            return Err(corrupt("blob", format!("not {}", hex(sha))));
        }
        Ok(raw)
    }
}

/// A blob's bytes as a pack stores them: compressed by zstd at `level` if that is smaller.
pub fn pack_bytes(raw: &[u8], level: i32) -> (Encoding, Vec<u8>) {
    match zstd::bulk::compress(raw, level) {
        Ok(mut packed) if packed.len() < raw.len() => {
            // `zstd::bulk::compress` allocates `compress_bound(raw.len())` capacity; shrink when
            // highly compressible payloads leave large slack capacity (board 15952, review 570
            // #3663).
            if packed.capacity() >= 4096 && packed.capacity() > packed.len().saturating_mul(2) {
                packed.shrink_to_fit();
            }
            (Encoding::Zstd, packed)
        }
        // Not smaller, or failed (it compresses what it is given): kept as it is.
        _ => (Encoding::Raw, raw.to_vec()),
    }
}

/// A record of a pack: a blob's header and its stored bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub sha: Sha,
    pub raw_len: u64,
    pub encoding: Encoding,
    pub stored: Vec<u8>,
}

impl Record {
    /// The record of `raw`, whose SHA-256 is `sha`, stored as [`pack_bytes`] stores it.
    pub fn of(sha: Sha, raw: &[u8], level: i32) -> Self {
        let (encoding, stored) = pack_bytes(raw, level);
        Self { sha, raw_len: raw.len() as u64, encoding, stored }
    }

    /// Encodes a 64-byte record header for a record whose stored bytes are already known/hashed
    /// (used both by [`Record::encode`] and streaming standalone packs in [`super::store`]).
    pub fn encode_header(
        sha: Sha,
        raw_len: u64,
        stored_len: u64,
        encoding: Encoding,
        stored_crc: u32,
    ) -> [u8; HEADER as usize] {
        let mut out = Vec::with_capacity(HEADER as usize);
        out.extend_from_slice(&RECORD_MAGIC);
        out.push(encoding.code());
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&raw_len.to_le_bytes());
        out.extend_from_slice(&stored_len.to_le_bytes());
        out.extend_from_slice(&sha);
        out.extend_from_slice(&stored_crc.to_le_bytes());
        let header_crc = crc(&out);
        out.extend_from_slice(&header_crc.to_le_bytes());
        out.try_into().expect("header length is exactly HEADER bytes")
    }

    /// Its bytes in a pack: its header, then its stored bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.stored.len().saturating_add(HEADER as usize));
        let header = Self::encode_header(
            self.sha,
            self.raw_len,
            self.stored.len() as u64,
            self.encoding,
            crc(&self.stored),
        );
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.stored);
        out
    }

    /// Its stored bytes' place, its record at `at` in its pack.
    pub fn stored_at(&self, at: u64) -> Stored {
        Stored {
            offset: at.saturating_add(HEADER),
            len: self.stored.len() as u64,
            raw_len: self.raw_len,
            encoding: self.encoding,
            crc: crc(&self.stored),
        }
    }
}

/// The records of a pack's bytes as written on the host's disk, from its start: each whole one,
/// its SHA-256 and where its stored bytes are, up to the first that isn't (torn by a crash, or
/// zeros past what was written), and where that one began: where the next record goes. Bytes read
/// back from the host's disk, checked: [`scan_with`] of bytes in memory, as tests hold a pack.
#[cfg(test)]
pub(crate) fn scan(bytes: &[u8]) -> (Vec<(Sha, Stored)>, u64) {
    let read = |at: u64, len: usize| -> Result<Vec<u8>, std::convert::Infallible> {
        let start = usize::try_from(at).unwrap_or(usize::MAX);
        let end = start.saturating_add(len).min(bytes.len());
        Ok(bytes.get(start..end).unwrap_or_default().to_vec())
    };
    match scan_with(bytes.len() as u64, read) {
        Ok(scanned) => scanned,
        Err(never) => match never {},
    }
}

/// [`scan`] of a pack of `size` bytes read through `read` (the `len` bytes at an offset, fewer
/// past its end), a record at a time: what it holds at once is a record's, [`MAX_BLOB`] at most,
/// whatever the file's length (review 501 finding 3156); and [`MAX_ENTRIES`] records at most, as
/// many as its table may name; and as many as leave room for their table within the largest pack,
/// [`MAX_PACK`], which is as large as one is uploaded (review 509 finding 3227). An error of
/// `read`'s is returned as it is: a disk failing is no torn record, which the pack would be cut at.
pub fn scan_with<E>(
    size: u64,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, E>,
) -> Result<(Vec<(Sha, Stored)>, u64), E> {
    let mut found = Vec::new();
    let mut at = 0u64;
    while (found.len() as u64) < MAX_ENTRIES {
        let Some(header_end) = at.checked_add(HEADER).filter(|end| *end <= size) else { break };
        let Some(header) = parse_header(&read(at, HEADER as usize)?) else { break };
        let closed = |end: u64| {
            // Invalid input yields no usable record.
            let entries = u64::try_from(found.len()).ok()?.checked_add(1)?;
            end.checked_add(entries.checked_mul(ENTRY)?)?.checked_add(TRAILER)
        };
        let Some(end) = header_end
            .checked_add(header.len)
            .filter(|end| *end <= size && closed(*end).is_some_and(|closed| closed <= MAX_PACK))
        else {
            break;
        };
        // Stream-verify the record's stored bytes in bounded `STREAM_CHUNK` slices so startup
        // crash recovery of multi-GiB standalone packs never buffers a full record in memory
        // (board 15908).
        let mut crc_hasher = extent_frame::Crc::new();
        let mut pos = 0u64;
        let mut complete = true;
        while pos < header.len {
            let Some(remaining) = header.len.checked_sub(pos) else {
                complete = false;
                break;
            };
            let take = usize::try_from(remaining.min(STREAM_CHUNK as u64)).unwrap_or(STREAM_CHUNK);
            let Some(read_at) = header_end.checked_add(pos) else {
                complete = false;
                break;
            };
            let chunk = read(read_at, take)?;
            if chunk.len() != take {
                complete = false;
                break;
            }
            crc_hasher.update(&chunk);
            let Some(next) = pos.checked_add(take as u64) else {
                complete = false;
                break;
            };
            pos = next;
        }
        if !complete || crc_hasher.finish() != header.crc {
            break;
        }
        let stored = Stored {
            offset: header_end,
            len: header.len,
            raw_len: header.raw_len,
            encoding: header.encoding,
            crc: header.crc,
        };
        found.push((header.sha, stored));
        at = end;
    }
    Ok((found, at))
}

/// Async counterpart of [`scan_with`], invoking `read` asynchronously per record/chunk so
/// startup pack recovery yields across every `host_fs::aio` syscall.
pub async fn scan_with_async<E, F>(
    size: u64,
    mut read: impl FnMut(u64, usize) -> F,
) -> Result<(Vec<(Sha, Stored)>, u64), E>
where
    F: std::future::Future<Output = Result<Vec<u8>, E>>,
{
    let mut found = Vec::new();
    let mut at = 0u64;
    while (found.len() as u64) < MAX_ENTRIES {
        let Some(header_end) = at.checked_add(HEADER).filter(|end| *end <= size) else { break };
        let Some(header) = parse_header(&read(at, HEADER as usize).await?) else { break };
        let closed = |end: u64| {
            // Invalid input yields no usable record.
            let entries = u64::try_from(found.len()).ok()?.checked_add(1)?;
            end.checked_add(entries.checked_mul(ENTRY)?)?.checked_add(TRAILER)
        };
        let Some(end) = header_end
            .checked_add(header.len)
            .filter(|end| *end <= size && closed(*end).is_some_and(|closed| closed <= MAX_PACK))
        else {
            break;
        };
        let mut crc_hasher = extent_frame::Crc::new();
        let mut pos = 0u64;
        let mut complete = true;
        while pos < header.len {
            let Some(remaining) = header.len.checked_sub(pos) else {
                complete = false;
                break;
            };
            let take = usize::try_from(remaining.min(STREAM_CHUNK as u64)).unwrap_or(STREAM_CHUNK);
            let Some(read_at) = header_end.checked_add(pos) else {
                complete = false;
                break;
            };
            let chunk = read(read_at, take).await?;
            if chunk.len() != take {
                complete = false;
                break;
            }
            crc_hasher.update(&chunk);
            let Some(next) = pos.checked_add(take as u64) else {
                complete = false;
                break;
            };
            pos = next;
        }
        if !complete || crc_hasher.finish() != header.crc {
            break;
        }
        let stored = Stored {
            offset: header_end,
            len: header.len,
            raw_len: header.raw_len,
            encoding: header.encoding,
            crc: header.crc,
        };
        found.push((header.sha, stored));
        at = end;
    }
    Ok((found, at))
}

/// A record's header, as [`parse_header`] reads it.
struct Header {
    sha: Sha,
    raw_len: u64,
    len: u64,
    encoding: Encoding,
    crc: u32,
}

/// The header of a record, its first [`HEADER`] bytes, if they are one: its CRC holding, its
/// fields of a blob a pack may hold.
fn parse_header(bytes: &[u8]) -> Option<Header> {
    let (checked, header_crc) = bytes.split_last_chunk::<4>()?;
    if bytes.len() != HEADER as usize || crc(checked) != u32::from_le_bytes(*header_crc) {
        return None;
    }
    let mut fields = Cursor::new(checked);
    if fields.array::<4>()? != RECORD_MAGIC {
        return None;
    }
    let encoding = Encoding::of(u32::from(fields.u8()?))?;
    if fields.array::<3>()? != [0; 3] {
        return None;
    }
    let raw_len = fields.u64()?;
    let len = fields.u64()?;
    let sha = fields.array::<SHA_LEN>()?;
    let crc = fields.u32()?;
    if !fields.is_empty() || !Stored::plausible(len, raw_len, encoding) {
        return None;
    }
    Some(Header { sha, raw_len, len, encoding, crc })
}

/// A pack's table: its blobs, in their records' order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub entries: Vec<(Sha, Stored)>,
}

impl Table {
    /// Its bytes: its entries, then the trailer of a pack whose records end at `records_end`.
    pub fn encode(&self, records_end: u64) -> Vec<u8> {
        let mut out = encode_entries(&self.entries);
        let toc_crc = crc(&out);
        let mut trailer = Vec::with_capacity(TRAILER as usize);
        trailer.extend_from_slice(&records_end.to_le_bytes());
        trailer.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        trailer.extend_from_slice(&toc_crc.to_le_bytes());
        trailer.extend_from_slice(&VERSION.to_le_bytes());
        let trailer_crc = crc(&[trailer.as_slice(), PACK_MAGIC.as_slice()].concat());
        trailer.extend_from_slice(&trailer_crc.to_le_bytes());
        trailer.extend_from_slice(&PACK_MAGIC);
        out.extend_from_slice(&trailer);
        out
    }

    /// What of a pack of `size` bytes its suffix must hold for its table: its trailer says how
    /// much, read from `trailer`, the pack's last [`TRAILER`] bytes.
    pub fn suffix_len(trailer: &[u8], size: u64) -> Result<u64, Corrupt> {
        let (toc_offset, _, _) = parse_trailer(trailer, size)?;
        size.checked_sub(toc_offset).ok_or_else(|| corrupt("pack", "its table past its end"))
    }

    /// The table of a pack of `size` bytes, from `suffix`, its last bytes (as many as
    /// [`Table::suffix_len`] says, or more): checked, its entries each within the pack's records.
    pub fn decode(suffix: &[u8], size: u64) -> Result<Self, Corrupt> {
        let at = suffix.len().checked_sub(TRAILER as usize).ok_or_else(|| {
            corrupt("pack", format!("{} bytes, short of a trailer", suffix.len()))
        })?;
        let (toc_offset, entries, toc_crc) = parse_trailer(suffix.get(at..).unwrap_or(&[]), size)?;
        let toc_len = entries.checked_mul(ENTRY).ok_or_else(|| corrupt("pack", "too many"))?;
        let toc_start = usize::try_from(toc_len)
            .ok()
            .and_then(|len| at.checked_sub(len))
            .ok_or_else(|| corrupt("pack", "its suffix short of its table"))?;
        let toc = suffix.get(toc_start..at).ok_or_else(|| corrupt("pack", "no table"))?;
        if crc(toc) != toc_crc {
            return Err(corrupt("pack", "its table fails its CRC"));
        }
        let entries = decode_entries(toc, entries, toc_offset)?;
        Ok(Self { entries })
    }
}

/// The entries' bytes in a table.
fn encode_entries(entries: &[(Sha, Stored)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len().saturating_mul(ENTRY as usize));
    for (sha, stored) in entries {
        out.extend_from_slice(sha);
        out.extend_from_slice(&stored.offset.to_le_bytes());
        out.extend_from_slice(&stored.len.to_le_bytes());
        out.extend_from_slice(&stored.raw_len.to_le_bytes());
        out.push(stored.encoding.code());
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&stored.crc.to_le_bytes());
    }
    out
}

/// `count` entries from `bytes`, each within a pack's records, which end at `records_end`, and
/// after the one before, a record's header between: in their records' order, none overlapping
/// another, so that all their stored bytes together are no more than the pack's (review 509
/// finding 3234).
fn decode_entries(
    bytes: &[u8],
    count: u64,
    records_end: u64,
) -> Result<Vec<(Sha, Stored)>, Corrupt> {
    let mut cursor = Cursor::new(bytes);
    let short = || corrupt("table", "short");
    let mut entries = Vec::with_capacity(usize::try_from(count.min(MAX_ENTRIES)).unwrap_or(0));
    // Where the next entry's stored bytes may start at the earliest.
    let mut next = HEADER;
    for _ in 0..count {
        let sha = cursor.array::<SHA_LEN>().ok_or_else(short)?;
        let offset = cursor.u64().ok_or_else(short)?;
        let len = cursor.u64().ok_or_else(short)?;
        let raw_len = cursor.u64().ok_or_else(short)?;
        let encoding = cursor.u8().ok_or_else(short)?;
        let pad = cursor.array::<3>().ok_or_else(short)?;
        let entry_crc = cursor.u32().ok_or_else(short)?;
        let encoding = Encoding::of(u32::from(encoding))
            .ok_or_else(|| corrupt("table", format!("encoding {encoding}")))?;
        if pad != [0; 3] {
            return Err(corrupt("table", "padding not zero"));
        }
        if !Stored::plausible(len, raw_len, encoding) {
            return Err(corrupt("table", format!("{len} bytes stored of {raw_len}")));
        }
        let end = offset.checked_add(len).ok_or_else(|| corrupt("table", "past a u64"))?;
        if offset < HEADER || end > records_end {
            return Err(corrupt("table", format!("{offset}..{end} not within its records")));
        }
        if offset < next {
            return Err(corrupt("table", format!("{offset}..{end} over the record before it")));
        }
        next = end.checked_add(HEADER).ok_or_else(|| corrupt("table", "past a u64"))?;
        entries.push((sha, Stored { offset, len, raw_len, encoding, crc: entry_crc }));
    }
    if !cursor.is_empty() {
        return Err(corrupt("table", "bytes past its entries"));
    }
    Ok(entries)
}

/// A pack's trailer, its last [`TRAILER`] bytes of `size`: where its table starts, how many
/// entries it holds, and its CRC, each checked against the pack's size.
fn parse_trailer(trailer: &[u8], size: u64) -> Result<(u64, u64, u32), Corrupt> {
    let mut cursor = Cursor::new(trailer);
    let short = || corrupt("pack", "short of a trailer");
    let toc_offset = cursor.u64().ok_or_else(short)?;
    let entries = u64::from(cursor.u32().ok_or_else(short)?);
    let toc_crc = cursor.u32().ok_or_else(short)?;
    let version = cursor.u32().ok_or_else(short)?;
    let trailer_crc = cursor.u32().ok_or_else(short)?;
    let magic = cursor.array::<8>().ok_or_else(short)?;
    if !cursor.is_empty() {
        return Err(corrupt("pack", "a trailer of more than 32 bytes"));
    }
    if magic != PACK_MAGIC {
        return Err(corrupt("pack", "no trailer"));
    }
    let checked = [trailer.get(..20).ok_or_else(short)?, PACK_MAGIC.as_slice()].concat();
    if crc(&checked) != trailer_crc {
        return Err(corrupt("pack", "its trailer fails its CRC"));
    }
    if version != VERSION {
        return Err(corrupt("pack", format!("version {version}: this build reads {VERSION}")));
    }
    if entries > MAX_ENTRIES {
        return Err(corrupt("pack", format!("{entries} entries")));
    }
    // No pack is larger, nor uploaded if it were (review 509 finding 3227).
    if size > MAX_PACK {
        return Err(corrupt("pack", format!("{size} bytes, past the largest pack")));
    }
    let end = entries
        .checked_mul(ENTRY)
        .and_then(|len| len.checked_add(TRAILER))
        .and_then(|len| len.checked_add(toc_offset));
    if end != Some(size) {
        return Err(corrupt("pack", format!("its table at {toc_offset} doesn't end at {size}")));
    }
    Ok((toc_offset, entries, toc_crc))
}

/// A pack's key in the bucket and its table, as a manifest lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub key: Arc<str>,
    pub table: Table,
}

/// An index manifest's bytes, listing `packs`.
pub fn encode_manifest(packs: &[Listed]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MANIFEST_MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&(packs.len() as u32).to_le_bytes());
    for pack in packs {
        out.extend_from_slice(&(pack.key.len() as u16).to_le_bytes());
        out.extend_from_slice(pack.key.as_bytes());
        out.extend_from_slice(&(pack.table.entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&encode_entries(&pack.table.entries));
    }
    let sum = crc(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    out
}

/// The packs a manifest's bytes list, each key under `packs_prefix`: checked. A pack's records'
/// end is not in a manifest: its entries are bounded by the largest pack's ([`MAX_PACK`]) instead,
/// a range past its pack's end read as none ([`Stored::unpack`] refuses what is short).
pub fn decode_manifest(bytes: &[u8], packs_prefix: &str) -> Result<Vec<Listed>, Corrupt> {
    let (body, sum) =
        bytes.split_last_chunk::<4>().ok_or_else(|| corrupt("manifest", "short of its CRC"))?;
    if crc(body) != u32::from_le_bytes(*sum) {
        return Err(corrupt("manifest", "fails its CRC"));
    }
    let mut cursor = Cursor::new(body);
    let short = || corrupt("manifest", "short");
    if cursor.array::<8>().ok_or_else(short)? != MANIFEST_MAGIC {
        return Err(corrupt("manifest", "not a manifest"));
    }
    let version = cursor.u32().ok_or_else(short)?;
    if version != VERSION {
        return Err(corrupt("manifest", format!("version {version}: this build reads {VERSION}")));
    }
    let packs = u64::from(cursor.u32().ok_or_else(short)?);
    if packs > MAX_MANIFEST_PACKS {
        return Err(corrupt("manifest", format!("{packs} packs")));
    }
    let mut listed = Vec::new();
    let mut total = 0u64;
    for _ in 0..packs {
        let key_len = usize::from(cursor.u16().ok_or_else(short)?);
        if key_len > MAX_KEY {
            return Err(corrupt("manifest", format!("a key of {key_len} bytes")));
        }
        let key = std::str::from_utf8(cursor.take(key_len).ok_or_else(short)?)
            .map_err(|_| corrupt("manifest", "a key not UTF-8"))?;
        if !is_pack_key(key, packs_prefix) {
            return Err(corrupt("manifest", format!("{key:?}: not a pack's key")));
        }
        let entries = u64::from(cursor.u32().ok_or_else(short)?);
        total = total.checked_add(entries).ok_or_else(short)?;
        if entries > MAX_ENTRIES || total > MAX_MANIFEST_ENTRIES {
            return Err(corrupt("manifest", format!("{total} entries")));
        }
        // Invalid input yields no usable record.
        let len = entries.checked_mul(ENTRY).and_then(|len| usize::try_from(len).ok());
        let bytes = cursor.take(len.ok_or_else(short)?).ok_or_else(short)?;
        let entries = decode_entries(bytes, entries, MAX_PACK)?;
        listed.push(Listed { key: key.into(), table: Table { entries } });
    }
    if !cursor.is_empty() {
        return Err(corrupt("manifest", "bytes past its packs"));
    }
    Ok(listed)
}

/// Whether `key` names a pack under `packs_prefix`: `<packs_prefix><yyyymmdd>/<32 hex>.pack`.
pub fn is_pack_key(key: &str, packs_prefix: &str) -> bool {
    let Some(rest) = key.strip_prefix(packs_prefix) else { return false };
    let Some((date, name)) = rest.split_once('/') else { return false };
    let Some(id) = name.strip_suffix(".pack") else { return false };
    date.len() == 8
        && date.bytes().all(|byte| byte.is_ascii_digit())
        && id.len() == 32
        && id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// An output of an action's result: its SHA-256, length, and where in the bucket it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub sha: Sha,
    pub size: u64,
    pub at: Option<(Arc<str>, Stored)>,
}

/// An action's result as kept: the result and its outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionResult {
    pub result: Vec<u8>,
    pub outputs: Vec<Output>,
}

impl ActionResult {
    /// Its wrapper's bytes in the bucket, every output's location in it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.result.len().saturating_add(64));
        out.extend_from_slice(&AC_MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&(self.result.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.result);
        out.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            out.extend_from_slice(&output.sha);
            out.extend_from_slice(&output.size.to_le_bytes());
            match &output.at {
                Some((key, stored)) => {
                    out.extend_from_slice(&(key.len() as u16).to_le_bytes());
                    out.extend_from_slice(key.as_bytes());
                    out.extend_from_slice(&encode_entries(&[(output.sha, *stored)]));
                }
                None => out.extend_from_slice(&0u16.to_le_bytes()),
            }
        }
        let sum = crc(&out);
        out.extend_from_slice(&sum.to_le_bytes());
        out
    }

    /// The result a wrapper's bytes hold, read from the bucket: checked, every output's location a
    /// pack's under `packs_prefix`.
    pub fn decode(bytes: &[u8], packs_prefix: &str) -> Result<Self, Corrupt> {
        let (body, sum) = bytes
            .split_last_chunk::<4>()
            .ok_or_else(|| corrupt("action result", "short of its CRC"))?;
        if crc(body) != u32::from_le_bytes(*sum) {
            return Err(corrupt("action result", "fails its CRC"));
        }
        let mut cursor = Cursor::new(body);
        let short = || corrupt("action result", "short");
        if cursor.array::<8>().ok_or_else(short)? != AC_MAGIC {
            return Err(corrupt("action result", "not an action result"));
        }
        let version = cursor.u32().ok_or_else(short)?;
        if version != VERSION {
            return Err(corrupt("action result", format!("version {version}")));
        }
        let len = u64::from(cursor.u32().ok_or_else(short)?);
        if len > MAX_RESULT {
            return Err(corrupt("action result", format!("a result of {len} bytes")));
        }
        let result = cursor.take(usize::try_from(len).map_err(|_| short())?).ok_or_else(short)?;
        let count = u64::from(cursor.u32().ok_or_else(short)?);
        if count > MAX_OUTPUTS {
            return Err(corrupt("action result", format!("{count} outputs")));
        }
        let mut outputs = Vec::new();
        for _ in 0..count {
            let sha = cursor.array::<SHA_LEN>().ok_or_else(short)?;
            let size = cursor.u64().ok_or_else(short)?;
            if size > MAX_BLOB {
                return Err(corrupt("action result", format!("an output of {size} bytes")));
            }
            let key_len = usize::from(cursor.u16().ok_or_else(short)?);
            let at = match key_len {
                0 => None,
                len if len > MAX_KEY => {
                    return Err(corrupt("action result", format!("a key of {len} bytes")));
                }
                len => {
                    let key = std::str::from_utf8(cursor.take(len).ok_or_else(short)?)
                        .map_err(|_| corrupt("action result", "a key not UTF-8"))?;
                    if !is_pack_key(key, packs_prefix) {
                        return Err(corrupt("action result", format!("{key:?}: not a pack's")));
                    }
                    let entry = cursor.take(ENTRY as usize).ok_or_else(short)?;
                    let decoded = decode_entries(entry, 1, MAX_PACK)?;
                    let Some(&(entry_sha, stored)) = decoded.first() else {
                        return Err(short());
                    };
                    if entry_sha != sha || stored.raw_len != size {
                        return Err(corrupt("action result", "an output's location of another"));
                    }
                    Some((Arc::from(key), stored))
                }
            };
            outputs.push(Output { sha, size, at });
        }
        if !cursor.is_empty() {
            return Err(corrupt("action result", "bytes past its outputs"));
        }
        Ok(Self { result: result.to_vec(), outputs })
    }
}

/// The civil date `(year, month, day)` of `days` since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`), for the date prefixes of the keys written.
#[allow(clippy::arithmetic_side_effects, reason = "bounded: days of a u64 of milliseconds")]
pub fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// `yyyymmdd` of `millis` since the epoch.
#[allow(clippy::arithmetic_side_effects, reason = "a division by a constant")]
pub fn date(millis: u64) -> String {
    let (year, month, day) = civil(millis / 86_400_000);
    format!("{year:04}{month:02}{day:02}")
}

#[cfg(test)]
mod bounds {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn table_checks_size_truncation_and_integrity(raw in prop::collection::vec(any::<u8>(), 1..4097), seed in any::<usize>()) {
            let sha = sha256(&raw);
            let record = Record::of(sha, &raw, 1);
            let end = record.encode().len() as u64;
            let table = Table { entries: vec![(sha, record.stored_at(0))] };
            let mut suffix = table.encode(end);
            let size = end.checked_add(suffix.len() as u64).unwrap();
            prop_assert_eq!(Table::decode(&suffix, size).unwrap(), table);
            for wrong in [0, 1, size.saturating_sub(1), size.saturating_add(1), u64::MAX] {
                prop_assert!(Table::decode(&suffix, wrong).is_err());
            }
            let at = seed.checked_rem(suffix.len()).unwrap();
            prop_assert!(Table::decode(suffix.get(..at).unwrap(), size).is_err());
            *suffix.get_mut(at).unwrap() ^= 1;
            prop_assert!(Table::decode(&suffix, size).is_err());
        }
    }
}
