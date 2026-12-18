// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Read results and slices of unpacked parts.

use super::*;

/// Summary of parts and bytes hydrated into [`Cache`] by [`Fetcher::hydrate_object`] or
/// [`Fetcher::fetch_ahead_range`] (board 15561, board 15562).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hydrated {
    /// Parts newly written into the part cache (bucket + peer combined).
    pub parts: u64,
    /// Stored bytes of those newly cached parts (bucket + peer combined).
    pub bytes: u64,
    /// Bucket GETs issued by this call (excluding coalesced waiters).
    pub gets: u64,
    /// Subset of `parts` fetched from warm/remote peers (`Source::Peer`) rather than local bucket GETs.
    pub peer_parts: u64,
    /// Stored bytes of `peer_parts`.
    pub peer_bytes: u64,
}

/// Result of [`Fetcher::read_sourced`]: unpacked bytes together with how many uncompressed bytes
/// missed all local/peer caches and were fetched from `Source::Bucket` (board 15562).
#[derive(Clone, Debug)]
pub struct ReadBytes {
    pub bytes: Vec<u8>,
    /// Uncompressed bytes of constituent parts whose backing source was `Source::Bucket` (never
    /// `Source::Peer`, `Source::PartCache`, or `Source::Memory`), computed unconditionally
    /// regardless of whether OTel tracing is enabled.
    pub bucket_bytes: u64,
    /// Farthest [`Source`] consulted across the parts of this read.
    pub source: Option<Source>,
}

/// Zero-copy view of a byte subrange within a cached [`PartBytes`] buffer (board 15886).
#[derive(Clone)]
pub struct PartSlice {
    pub(super) bytes: PartBytes,
    pub(super) range: Range<usize>,
}

impl PartSlice {
    pub(super) fn new(bytes: PartBytes, range: Range<usize>) -> Self {
        assert!(
            range.start <= range.end && range.end <= bytes.len(),
            "PartSlice range {range:?} out of bounds for {} bytes",
            bytes.len()
        );
        Self { bytes, range }
    }
}

impl std::ops::Deref for PartSlice {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[self.range.clone()]
    }
}

impl AsRef<[u8]> for PartSlice {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl std::fmt::Debug for PartSlice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartSlice").field("len", &self.len()).finish()
    }
}

/// Zero-copy sequence of unpacked part slices returned by [`Fetcher::read_chunks`],
/// [`Fetcher::read_sourced_chunks`], and [`Fetcher::read_local_cached_chunks`] (board 15886).
///
/// Holding [`PartSlice`] handles directly avoids allocating and copying a separate `Vec<u8>`
/// per read, keeping cold Zstd bucket reads under default 64 MiB `Memory` well within the
/// 2 MiB/MiB allocation budget while still allowing `PartMemory::take_spare_buf` to reclaim
/// buffers once callers drop the returned handle.
#[derive(Clone, Default)]
pub struct ReadChunks {
    pub(super) slices: Vec<PartSlice>,
    pub(super) len: usize,
}

impl ReadChunks {
    pub(super) fn from_slices(slices: Vec<PartSlice>, len: usize) -> Self {
        Self { slices, len }
    }

    /// Wraps an already-owned `Vec<u8>` without copying or reallocating its buffer.
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        if len == 0 {
            return Self::default();
        }
        let held = bytes.capacity() as u64;
        let part = PartBytes::from_owned(Arc::new(bytes), held);
        Self { slices: vec![PartSlice::new(part, 0..len)], len }
    }

    /// Total number of bytes across all slices.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether these chunks contain zero bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ordered zero-copy byte slices covering this read.
    pub fn slices(&self) -> &[PartSlice] {
        &self.slices
    }

    /// Copies up to `dst.len()` bytes from these slices into `dst`, returning the number of bytes
    /// copied.
    pub fn copy_into(&self, dst: &mut [u8]) -> usize {
        let mut pos = 0usize;
        for slice in &self.slices {
            let avail = dst.len().saturating_sub(pos);
            if avail == 0 {
                break;
            }
            let n = slice.len().min(avail);
            dst[pos..pos + n].copy_from_slice(&slice[..n]);
            pos += n;
        }
        pos
    }

    /// Materializes the slices into a single contiguous `Vec<u8>`.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len);
        for slice in &self.slices {
            out.extend_from_slice(slice);
        }
        out
    }

    /// Compares the byte sequence against `other` without allocating.
    pub fn equals_slice(&self, other: &[u8]) -> bool {
        if self.len != other.len() {
            return false;
        }
        let mut pos = 0usize;
        for slice in &self.slices {
            let n = slice.len();
            if &**slice != &other[pos..pos + n] {
                return false;
            }
            pos += n;
        }
        true
    }
}

impl std::fmt::Debug for ReadChunks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadChunks")
            .field("len", &self.len)
            .field("slices", &self.slices.len())
            .finish()
    }
}

impl PartialEq<[u8]> for ReadChunks {
    fn eq(&self, other: &[u8]) -> bool {
        self.equals_slice(other)
    }
}

impl PartialEq<&[u8]> for ReadChunks {
    fn eq(&self, other: &&[u8]) -> bool {
        self.equals_slice(other)
    }
}

impl PartialEq<Vec<u8>> for ReadChunks {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.equals_slice(other)
    }
}

impl From<Vec<u8>> for ReadChunks {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_vec(bytes)
    }
}

/// Result of [`Fetcher::read_sourced_chunks`]: zero-copy unpacked [`ReadChunks`] together with
/// `Source::Bucket` miss bytes and farthest [`Source`] (board 15562, board 15886).
#[derive(Clone, Debug)]
pub struct ReadSourcedChunks {
    pub chunks: ReadChunks,
    pub bucket_bytes: u64,
    pub source: Option<Source>,
}
