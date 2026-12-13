// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The snapshot state's encoding: little-endian numbers, byte strings as a
//! `u32` length and the bytes, lists as a `u32` count and the items.
//!
//! The decoder checks every length against what is left, so a damaged state
//! fails with an error instead of a huge allocation or a panic.

use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::error::{Error, Result};

#[derive(Default)]
pub(crate) struct Encoder {
    buf: Vec<u8>,
    limit: Option<usize>,
    error: Option<Error>,
}

impl Encoder {
    /// Creates an encoder that stops allocating and records an error if the
    /// encoded output would exceed `limit` bytes or any length exceeds `u32::MAX`
    /// (review 367 #2171).
    pub(crate) fn capped(limit: usize) -> Self {
        Self { buf: Vec::new(), limit: Some(limit), error: None }
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        debug_assert!(self.error.is_none(), "Encoder error ignored: {:?}", self.error);
        self.buf
    }

    pub(crate) fn finish_checked(self) -> Result<Vec<u8>> {
        if let Some(err) = self.error {
            return Err(err);
        }
        Ok(self.buf)
    }

    pub(crate) fn has_error(&self) -> bool {
        self.error.is_some()
    }

    /// Remaining bytes allowed before hitting this encoder's cap, if any (review 370 #2194).
    pub(crate) fn remaining_budget(&self) -> Option<u64> {
        self.limit.map(|limit| limit.saturating_sub(self.buf.len()) as u64)
    }

    pub(crate) fn fail(&mut self, err: Error) {
        if self.error.is_none() {
            self.error = Some(err);
        }
    }

    fn push_bytes(&mut self, b: &[u8]) {
        if self.error.is_some() {
            return;
        }
        if let Some(limit) = self.limit
            && self.buf.len().checked_add(b.len()).is_none_or(|n| n > limit)
        {
            self.error =
                Some(Error::Snapshot(format!("snapshot state exceeds limit of {limit} bytes")));
            return;
        }
        self.buf.extend_from_slice(b);
    }

    /// Appends already-encoded bytes without a length prefix.
    pub(crate) fn raw_tail(&mut self, b: &[u8]) {
        self.push_bytes(b);
    }

    pub(crate) fn u8(&mut self, v: u8) {
        self.push_bytes(&[v]);
    }

    pub(crate) fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.push_bytes(&v.to_le_bytes());
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.push_bytes(&v.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.push_bytes(&v.to_le_bytes());
    }

    pub(crate) fn i64(&mut self, v: i64) {
        self.push_bytes(&v.to_le_bytes());
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.count(b.len());
        self.push_bytes(b);
    }

    pub(crate) fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    /// A list's item count.
    pub(crate) fn count(&mut self, n: usize) {
        if self.error.is_some() {
            return;
        }
        match u32::try_from(n) {
            Ok(v) => self.u32(v),
            // Record the length error on the encoder.
            Err(_) => {
                self.error =
                    Some(Error::Snapshot(format!("snapshot field length {n} exceeds u32::MAX")));
            }
        }
    }

    /// A plain-data structure as its bytes, with its length (so that a
    /// structure of another size is caught on decoding).
    pub(crate) fn raw<T: IntoBytes + Immutable + ?Sized>(&mut self, v: &T) {
        self.bytes(v.as_bytes());
    }
}

pub(crate) struct Decoder<'a> {
    buf: &'a [u8],
}

fn damaged(what: &str) -> Error {
    Error::Snapshot(format!("the snapshot's state is damaged: {what}"))
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(damaged("it ends early"));
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(damaged(&format!("{v} is not a boolean"))),
        }
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    pub(crate) fn str(&mut self) -> Result<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| damaged("a string is not UTF-8"))
    }

    /// A list's item count, checked against what is left: each item takes
    /// at least `min_item` bytes.
    pub(crate) fn count(&mut self, min_item: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n.saturating_mul(min_item.max(1)) > self.buf.len() {
            return Err(damaged("a list is longer than the state"));
        }
        Ok(n)
    }

    /// A plain-data structure [`Encoder::raw`] wrote.
    pub(crate) fn raw<T: FromBytes>(&mut self) -> Result<T> {
        let bytes = self.bytes()?;
        T::read_from_bytes(bytes).map_err(|_| {
            damaged(&format!(
                "{} bytes for a {}-byte {}",
                bytes.len(),
                size_of::<T>(),
                std::any::type_name::<T>()
            ))
        })
    }

    /// How many bytes are left.
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// The state must end here.
    pub(crate) fn end(&self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(damaged(&format!("{} bytes after its end", self.buf.len())))
        }
    }
}
