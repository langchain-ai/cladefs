// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Frozen read-only on-disk format decoder for legacy host-shared POSIX WAL volumes
//! (`formats/local-wal/1/`, board 16717).
//!
//! The live `PosixWal` ring writer was retired by board 17308 in favor of running per-cell
//! directories directly on EBS/PVC under [`crate::wal_volume::WalVolume`]. This module
//! keeps the frozen v1 format codec and golden corpus intact so:
//! - `formats/local-wal/1/` remains verified under `scripts/format-freeze.py`, and
//! - [`crate::wal_volume::WalVolume::open`] automatically upgrades legacy `<disk>/wal/wal.sb`
//!   files on startup by inheriting their exact 16-byte RFC 9562 UUIDv7.

pub mod format;

pub use format::{
    DEFAULT_SEGMENT_BYTES, FORMAT, FormatError, MAX_SEGMENT_BYTES, MIN_SEGMENT_BYTES,
    SUPERBLOCK_FILE, Superblock, WalCommitPayload,
};
