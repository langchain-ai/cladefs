// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Lightweight, zero-dependency structured input consumer for fuzz harnesses.
//!
//! Turns a raw fuzz byte slice into typed primitives, bounded byte slices, and enum choices
//! without ever panicking on short inputs (returning default/zeroed values at EOF).

/// Deterministic structured consumer over a fuzz input slice.
#[derive(Clone, Copy, Debug)]
pub struct InputCursor<'a> {
    bytes: &'a [u8],
}

impl<'a> InputCursor<'a> {
    /// Wraps `bytes` as a structured cursor.
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns `true` when no bytes remain.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns the number of unread bytes remaining.
    #[inline]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns the unread tail without consuming it.
    #[inline]
    pub const fn remaining(&self) -> &'a [u8] {
        self.bytes
    }

    /// Consumes and returns the unread tail.
    #[inline]
    pub fn take_rest(&mut self) -> &'a [u8] {
        let rest = self.bytes;
        self.bytes = &[];
        rest
    }

    /// Consumes a single byte, returning `0` at EOF.
    #[inline]
    pub fn u8(&mut self) -> u8 {
        match self.bytes.split_first() {
            Some((&b, rest)) => {
                self.bytes = rest;
                b
            }
            None => 0,
        }
    }

    /// Consumes a boolean derived from the next byte's low bit.
    #[inline]
    pub fn bool(&mut self) -> bool {
        self.u8() & 1 != 0
    }

    /// Consumes a little-endian `u16` (zero-padded if fewer than 2 bytes remain).
    #[inline]
    pub fn u16(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        let n = self.bytes.len().min(2);
        buf[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes = &self.bytes[n..];
        u16::from_le_bytes(buf)
    }

    /// Consumes a little-endian `u32` (zero-padded if fewer than 4 bytes remain).
    #[inline]
    pub fn u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        let n = self.bytes.len().min(4);
        buf[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes = &self.bytes[n..];
        u32::from_le_bytes(buf)
    }

    /// Consumes a little-endian `u64` (zero-padded if fewer than 8 bytes remain).
    #[inline]
    pub fn u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        let n = self.bytes.len().min(8);
        buf[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes = &self.bytes[n..];
        u64::from_le_bytes(buf)
    }

    /// Consumes an index in `0..bound` (returns `0` when `bound == 0`).
    #[inline]
    pub fn usize_below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        if bound <= 256 {
            usize::from(self.u8()) % bound
        } else if bound <= 65_536 {
            usize::from(self.u16()) % bound
        } else {
            (self.u64() as usize) % bound
        }
    }

    /// Consumes an integer in `min..=max`.
    #[inline]
    pub fn u64_range(&mut self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        let span = max.wrapping_sub(min);
        if span == u64::MAX { self.u64() } else { min.wrapping_add(self.u64() % (span + 1)) }
    }

    /// Consumes up to `max_len` bytes, prefixed by a compact length drawn from the cursor.
    #[inline]
    pub fn bytes(&mut self, max_len: usize) -> &'a [u8] {
        if self.bytes.is_empty() || max_len == 0 {
            return &[];
        }
        let want = self.usize_below(max_len.saturating_add(1));
        let n = want.min(self.bytes.len());
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        head
    }

    /// Consumes exactly `len` bytes if available, or all remaining bytes otherwise.
    #[inline]
    pub fn take_exact_or_rest(&mut self, len: usize) -> &'a [u8] {
        let n = len.min(self.bytes.len());
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        head
    }

    /// Chooses an element from `items` (returns `None` only when `items` is empty).
    #[inline]
    pub fn choose<'b, T>(&mut self, items: &'b [T]) -> Option<&'b T> {
        if items.is_empty() {
            return None;
        }
        let idx = self.usize_below(items.len());
        items.get(idx)
    }
}
