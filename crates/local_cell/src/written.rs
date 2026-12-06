// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the bytes this process's cells wrote to their files, by kind (TASK-310): what a host's
//! disk is asked to take of a cell, each byte a guest writes once in a segment's raw file, as the
//! write-ahead log, and once more framed, in the closed segment's framed file, which object storage
//! keeps. Written through the host's page cache: what of a raw file goes before it is written back,
//! its segment framed, its pages leave dirty, never reaching the disk (the process's
//! `cancelled_write_bytes`, /proc/PID/io).

use std::sync::atomic::{AtomicU64, Ordering};

/// What a cell wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A guest's writes, as it writes them: to the open segment's raw file, or to an open extent's
    /// own, if it is large from its first write.
    Raw,
    /// A commit's copies of the extents it seals, not in one run of the open segment, into it.
    Copied,
    /// Closed segments, framed.
    Framed,
    /// Extents stored in files of their own, framed as they are sealed: large ones.
    Own,
    /// The segments' logs of the commits in them, and the write-ahead log's start.
    Log,
    /// cladefs: the extents its writer relocated out of its sparse segments in the bucket, into
    /// its open segment (doc-27): what writers' compaction costs the host's disk.
    Relocated,
}

/// The bytes this process's cells wrote, by kind ([`written`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub raw: u64,
    pub copied: u64,
    pub framed: u64,
    pub own: u64,
    pub log: u64,
    pub relocated: u64,
    /// The writes, of every kind, each to a range of a file: what the host's kernel counts the
    /// pages of, as it dirties them, each write's at most one page more than its bytes take
    /// (TASK-330.2).
    pub writes: u64,
}

impl Written {
    /// Each kind, by its name in the extent daemon's stats.
    pub fn named(&self) -> [(&'static str, u64); 6] {
        [
            ("raw", self.raw),
            ("copied", self.copied),
            ("framed", self.framed),
            ("own", self.own),
            ("log", self.log),
            ("relocated", self.relocated),
        ]
    }
}

// The process's count, every simulated host's together, as a process's metrics are.
static WRITTEN: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
// The process's count, every simulated host's together, as a process's metrics are.
static WRITES: AtomicU64 = AtomicU64::new(0);
// The process's count, every simulated host's together, as a process's metrics are.
static RELOCATIONS: AtomicU64 = AtomicU64::new(0);

/// A cell of this process's wrote `bytes` of `kind`, in one write.
pub(crate) fn wrote(kind: Kind, bytes: usize) {
    WRITTEN[kind as usize].fetch_add(bytes as u64, Ordering::Relaxed);
    WRITES.fetch_add(1, Ordering::Relaxed);
}

/// cladefs: a relocation round of a cell of this process's committed what it copied, and made the
/// commit durable (doc-27).
pub(crate) fn relocation_committed() {
    RELOCATIONS.fetch_add(1, Ordering::Relaxed);
}

/// cladefs: the relocation rounds this process's cells committed since it started, each durable:
/// what tells a simulation its runs relocated, as [`Written::relocated`] counts the bytes copied,
/// which a round's commit may yet fail to name (board 14568).
pub fn relocations_committed() -> u64 {
    RELOCATIONS.load(Ordering::Relaxed)
}

/// The bytes this process's cells wrote since it started, by kind.
pub fn written() -> Written {
    let load = |kind: Kind| WRITTEN[kind as usize].load(Ordering::Relaxed);
    Written {
        raw: load(Kind::Raw),
        copied: load(Kind::Copied),
        framed: load(Kind::Framed),
        own: load(Kind::Own),
        log: load(Kind::Log),
        relocated: load(Kind::Relocated),
        writes: WRITES.load(Ordering::Relaxed),
    }
}
