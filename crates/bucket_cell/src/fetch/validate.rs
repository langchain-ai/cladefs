// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Part authentication, unpacking and checks on whole and coalesced reads.

use super::*;

pub(super) enum AuthenticatedCached {
    Unpacked(PartBytes),
    Stored(Checked<Vec<u8>>),
}

/// Unpacks a Zstd part directly from a mutable slice (such as a reused direct-I/O bounce buffer),
/// avoiding an intermediate `Vec<u8>` allocation for the ciphertext (board 2530 / TASK-567,
/// review 492 #3097).
pub(super) fn unpack_slice_in_place(
    opened_part: &extent_frame::Part,
    stored: CheckedMut<'_>,
    recent: &PartMemory,
) -> Result<PartBytes, extent_frame::Error> {
    let len = opened_part.len() as usize;
    let mut out = recent.take_spare_buf(len).unwrap_or_else(|| vec![0; len].into_boxed_slice());
    opened_part.unpack_into(stored, &mut out)?;
    UNPACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(PartBytes::from_box(out))
}

/// Unpacks an owned stored part in place without copying its ciphertext or raw plaintext
/// (board 12313, board 2530 / TASK-567, review 492 #3096).
pub(super) fn unpack_buffer(
    opened_part: &extent_frame::Part,
    stored: Checked<Vec<u8>>,
    recent: &PartMemory,
) -> Result<PartBytes, extent_frame::Error> {
    let len = opened_part.len() as usize;
    match opened_part.stored.encoding {
        extent_frame::Encoding::Raw => {
            let (mut stored, opened_len) =
                stored.with_mut(|bytes| opened_part.open(bytes).map(|packed| packed.len()));
            if opened_len? != len {
                return Err(extent_frame::Error::Corrupt(extent_frame::Corrupt(
                    "an object's raw part, of the wrong length".to_owned(),
                )));
            }
            stored.truncate(len);
            Ok(PartBytes::from_box(stored.into_boxed_slice()))
        }
        extent_frame::Encoding::Zstd => {
            stored.with_mut(|bytes| unpack_slice_in_place(opened_part, bytes, recent)).1
        }
    }
}

pub(super) fn unpack_owned(
    opened_part: &extent_frame::Part,
    key: &str,
    number: u64,
    stored: Checked<Vec<u8>>,
    recent: &PartMemory,
) -> Result<PartBytes, Error> {
    unpack_buffer(opened_part, stored, recent).map_err(|err| match err {
        extent_frame::Error::Corrupt(err) => {
            Error::Corrupt(format!("part {number} of {key}: {err}"))
        }
        err => Error::from(err),
    })
}

/// Validates a whole framed object fetched by [`Fetcher::hydrate_object`] (board 15561): checks
/// its trailer, total size, tail CRCs (table + footer), and every stored part's CRC before any
/// byte is written to `PartCache`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn validate_whole_object(
    key: &str,
    bytes: &[u8],
) -> Result<(object::Tail, Vec<(u64, Range<usize>)>), Error> {
    let frame = extent_frame::Frame::of_trailer(bytes)?;
    if frame.size() != bytes.len() as u64 {
        return Err(Error::Corrupt(format!(
            "{key}: whole object length {} differs from frame size {}",
            bytes.len(),
            frame.size()
        )));
    }
    let tail_range = frame.tail();
    let tail_start = usize::try_from(tail_range.start)
        .map_err(|_| Error::Corrupt(format!("{key}: tail start overflows usize")))?;
    let tail_end = usize::try_from(tail_range.end)
        .map_err(|_| Error::Corrupt(format!("{key}: tail end overflows usize")))?;
    let tail_slice = bytes
        .get(tail_start..tail_end)
        .ok_or_else(|| Error::Corrupt(format!("{key}: tail range out of bounds")))?;
    let tail = object::Tail::of(key, tail_slice.to_vec())?;
    let mut parts = Vec::with_capacity(tail.parts.stored.len());
    for (idx, stored) in tail.parts.stored.iter().enumerate() {
        let part = idx as u64;
        let range = stored.range();
        let start = usize::try_from(range.start)
            .map_err(|_| Error::Corrupt(format!("part {part} of {key}: start overflows usize")))?;
        let end = usize::try_from(range.end)
            .map_err(|_| Error::Corrupt(format!("part {part} of {key}: end overflows usize")))?;
        let slice = bytes
            .get(start..end)
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}, past its end")))?;
        if stored.check(slice).is_err() {
            return Err(Error::Corrupt(format!("part {part} of {key}, by its CRC")));
        }
        parts.push((part, start..end));
    }
    Ok((tail, parts))
}

/// Validates a contiguous multi-part byte span fetched by [`Fetcher::fetch_ahead_range`]
/// (board 15561): checks bounds and every constituent part's CRC before caching.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(super) fn validate_coalesced_run(
    key: &str,
    base_offset: u64,
    bytes: &[u8],
    run: &[(u64, extent_frame::Stored)],
) -> Result<Vec<(u64, Range<usize>)>, Error> {
    let mut slices = Vec::with_capacity(run.len());
    for &(part, stored) in run {
        let rel_start = stored
            .offset
            .checked_sub(base_offset)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}: offset underflow")))?;
        let len = usize::try_from(stored.len)
            .map_err(|_| Error::Corrupt(format!("part {part} of {key}: len overflows usize")))?;
        let rel_end = rel_start
            .checked_add(len)
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}: end overflows usize")))?;
        let slice = bytes
            .get(rel_start..rel_end)
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}, past its end")))?;
        if stored.check(slice).is_err() {
            return Err(Error::Corrupt(format!("part {part} of {key}, by its CRC")));
        }
        slices.push((part, rel_start..rel_end));
    }
    Ok(slices)
}

impl<B: Bucket> Fetching<B> {
    /// Authenticates the part cache's CRC-checked bytes against the AEAD/GMAC/sectors tag.
    /// Unpacks in place for demand reads that need no stored bytes (board 2530 / TASK-567,
    /// review 473 #2983, review 492 #3096).
    pub(super) fn authenticate_cached_owned(
        &self,
        id: &Flown,
        key: &str,
        part: u64,
        tail: &Tail,
        bytes: Checked<Vec<u8>>,
        need_stored: bool,
    ) -> Result<Result<AuthenticatedCached, Option<extent_frame::Corrupt>>, Error> {
        let (want_unpacked_now, need_stored_now) = self
            .memory
            .parts
            .lock()
            .unwrap()
            .flights
            .get(id)
            .map_or((false, need_stored), |w| (w.want_unpacked, w.need_stored));
        match tail.opened(&self.memory.keys, key) {
            Ok(opened_parts) => {
                let opened_part = part_of(&opened_parts, key, part)?;
                if !opened_part.is_keyed_open() {
                    // Review 477 #3014: never trust unverified `PartCache` bytes for keyless
                    // `Authenticated` objects (`is_unchecked()`); for keyless `Encrypted`
                    // (`Locked`), allow `PartCache` only when serving raw ciphertext to a peer
                    // (`need_stored_now`), where the peer verifies the AEAD tag.
                    let allow = need_stored_now
                        && !opened_part.is_unchecked()
                        && bytes.stored() == opened_part.stored;
                    return Ok(if allow {
                        Ok(AuthenticatedCached::Stored(bytes))
                    } else {
                        Err(None)
                    });
                }
                if want_unpacked_now && !need_stored_now {
                    match unpack_buffer(&opened_part, bytes, &self.memory.recent) {
                        Ok(plain) => Ok(Ok(AuthenticatedCached::Unpacked(plain))),
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(err) => Err(Error::from(err)),
                    }
                } else {
                    let bytes = match bytes.for_stored(opened_part.stored) {
                        Ok(bytes) => bytes,
                        Err(err) => return Ok(Err(Some(err))),
                    };
                    match opened_part.verify_stored(bytes.borrowed()) {
                        Ok(()) => Ok(Ok(AuthenticatedCached::Stored(bytes))),
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(extent_frame::Error::NoKey(_)) => {
                            Ok(Ok(AuthenticatedCached::Stored(bytes)))
                        }
                        Err(err) => Err(Error::from(err)),
                    }
                }
            }
            Err(Error::NoKey(_)) => {
                Ok(if need_stored_now && bytes.stored() == tail.part(key, part)?.stored {
                    Ok(AuthenticatedCached::Stored(bytes))
                } else {
                    Err(None)
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Authenticates `bytes` (already CRC-checked) against the AEAD/GMAC/sectors tag of `part`
    /// when this host holds the object's DEK (`is_keyed_open()`), unpacking in one pass on demand
    /// flights that don't also need stored bytes (board 2622, review 473 #2982/#2983).
    /// When `require_keyed` is `true` (peer bytes), returns `Ok(Err(None))` whenever the DEK is
    /// unavailable (including keyless `Authenticated` objects) so unauthenticated bytes are never
    /// admitted into cache.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn authenticate_stored(
        &self,
        id: &Flown,
        key: &str,
        part: u64,
        tail: &Tail,
        bytes: Checked<&[u8]>,
        need_stored: bool,
        require_keyed: bool,
    ) -> Result<Result<Option<PartBytes>, Option<extent_frame::Corrupt>>, Error> {
        let (want_unpacked_now, need_stored_now) = self
            .memory
            .parts
            .lock()
            .unwrap()
            .flights
            .get(id)
            .map_or((false, need_stored), |w| (w.want_unpacked, w.need_stored));
        match tail.opened(&self.memory.keys, key) {
            Ok(opened_parts) => {
                let opened_part = part_of(&opened_parts, key, part)?;
                if !opened_part.is_keyed_open() {
                    // Review 477 #3014: never trust unverified `PartCache` or peer bytes for
                    // keyless `Authenticated` objects (`is_unchecked()`); for keyless `Encrypted`
                    // (`Locked`), allow `PartCache` only when serving raw ciphertext to a peer
                    // (`!require_keyed && need_stored_now`), where the peer verifies the AEAD tag.
                    let allow = !require_keyed && need_stored_now && !opened_part.is_unchecked();
                    return Ok(if allow { Ok(None) } else { Err(None) });
                }
                if want_unpacked_now && !need_stored_now {
                    let len = opened_part.len() as usize;
                    let mut out = self
                        .memory
                        .recent
                        .take_spare_buf(len)
                        .unwrap_or_else(|| vec![0; len].into_boxed_slice());
                    match opened_part.unpack_copy_into(bytes, &mut out) {
                        Ok(()) => {
                            if opened_part.stored.encoding == extent_frame::Encoding::Zstd {
                                UNPACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Ok(Ok(Some(PartBytes::from_box(out))))
                        }
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(err) => Err(Error::from(err)),
                    }
                } else {
                    match opened_part.verify_stored(bytes) {
                        Ok(()) => Ok(Ok(None)),
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(extent_frame::Error::NoKey(_)) => {
                            Ok(if require_keyed { Err(None) } else { Ok(None) })
                        }
                        Err(err) => Err(Error::from(err)),
                    }
                }
            }
            Err(Error::NoKey(_)) => {
                let allow = !require_keyed && need_stored_now;
                Ok(if allow { Ok(None) } else { Err(None) })
            }
            Err(err) => Err(err),
        }
    }
}
