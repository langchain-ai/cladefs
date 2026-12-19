// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The message limit a LISAFS client session negotiated, shared by the session's channels.

use cladefs_lisafs_guest::wire::MessageLimit;
use std::sync::atomic::{AtomicU32, Ordering};

/// The message limit a session's mount reply negotiated, read by each channel of the session.
///
/// It holds only a [`MessageLimit`]: what sets it is a decoded mount reply, whose limit the
/// decoder checked, so no reader bounds it again (board 17731: of three holders that each bounded
/// the raw `u32` their own way, the FIEMAP bypass's didn't).
#[derive(Debug)]
pub(crate) struct NegotiatedLimit(AtomicU32);

impl NegotiatedLimit {
    /// The limit before the mount reply: [`MessageLimit::DEFAULT`].
    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(MessageLimit::DEFAULT.bytes()))
    }

    pub(crate) fn set(&self, limit: MessageLimit) {
        self.0.store(limit.bytes(), Ordering::Release);
    }

    /// The limit in bytes, within `MIN_MESSAGE_SIZE..=MAX_ALLOWED_MESSAGE_SIZE`.
    pub(crate) fn bytes(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }
}
