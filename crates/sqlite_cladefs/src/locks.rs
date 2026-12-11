// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! SQLite's file locks, among the connections of one process: a database's device is its process's
//! alone, so no other process takes them.
//!
//! A connection holds one of SQLite's levels: none, shared (reading), reserved (about to write),
//! pending (waiting for readers to go, keeping new ones out) or exclusive (writing). Any number
//! hold shared; one at most holds more.

/// SQLite's lock levels (`SQLITE_LOCK_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    None = 0,
    Shared = 1,
    Reserved = 2,
    Pending = 3,
    Exclusive = 4,
}

impl Level {
    pub fn from_sqlite(level: i32) -> Option<Self> {
        Some(match level {
            0 => Self::None,
            1 => Self::Shared,
            2 => Self::Reserved,
            3 => Self::Pending,
            4 => Self::Exclusive,
            _ => return None,
        })
    }
}

/// What a file's connections hold.
#[derive(Debug, Default)]
pub struct Locks {
    /// How many hold shared or more.
    shared: u32,
    /// The level of the one holding more than shared, if any.
    writer: Option<Level>,
}

impl Locks {
    /// Raises `held`, a connection's level, to `want`, or as far as it gets: whether it got there.
    /// Short of exclusive, it keeps pending, which keeps new readers out.
    pub fn lock(&mut self, held: &mut Level, want: Level) -> bool {
        if *held >= want {
            return true;
        }
        if *held == Level::None {
            if matches!(self.writer, Some(Level::Pending | Level::Exclusive)) {
                return false;
            }
            self.shared += 1;
            *held = Level::Shared;
        }
        if want == Level::Shared {
            return true;
        }
        if *held == Level::Shared {
            if self.writer.is_some() {
                return false;
            }
            *held = Level::Reserved;
            self.writer = Some(Level::Reserved);
        }
        if want == Level::Reserved {
            return true;
        }
        *held = match self.shared {
            1 => Level::Exclusive,
            _ => Level::Pending,
        };
        self.writer = Some(*held);
        *held == Level::Exclusive
    }

    /// Lowers `held` to `want`, shared or none.
    pub fn unlock(&mut self, held: &mut Level, want: Level) {
        assert!(want <= Level::Shared, "unlocking to {want:?}");
        if *held > Level::Shared {
            self.writer = None;
            *held = Level::Shared;
        }
        if want == Level::None && *held == Level::Shared {
            self.shared -= 1;
            *held = Level::None;
        }
    }

    /// Whether a connection holds more than shared.
    pub fn reserved(&self) -> bool {
        self.writer.is_some()
    }
}
