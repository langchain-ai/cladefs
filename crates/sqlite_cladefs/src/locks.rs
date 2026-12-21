// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! SQLite's file locks, among the connections of one process: a database's device is its process's
//! alone, so no other process takes them.
//!
//! A connection holds one of SQLite's levels: none, shared (reading), reserved (about to write),
//! pending (waiting for readers to go, keeping new ones out) or exclusive (writing). Any number
//! hold shared; one at most holds more.

use std::sync::atomic::{AtomicU64, Ordering};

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

/// Lock-free atomic state of a file's SQLite locks across connections in one process.
///
/// Bit layout:
/// - bits `0..32`: `shared` reader count (`u32`, including any writer holding `>= Shared`)
/// - bits `32..35`: writer level (`0 = None`, `2 = Reserved`, `3 = Pending`, `4 = Exclusive`)
#[derive(Debug, Default)]
pub struct Locks(AtomicU64);

const WRITER_SHIFT: u32 = 32;
const SHARED_MASK: u64 = 0xffff_ffff;

#[inline]
fn unpack(state: u64) -> (u32, u8) {
    ((state & SHARED_MASK) as u32, (state >> WRITER_SHIFT) as u8)
}

#[inline]
fn pack(shared: u32, writer: u8) -> u64 {
    u64::from(shared) | (u64::from(writer) << WRITER_SHIFT)
}

impl Locks {
    /// Raises `held`, a connection's level, to `want`, or as far as it gets: whether it got there.
    /// Short of exclusive, it keeps pending, which keeps new readers out.
    pub fn lock(&self, held: &mut Level, want: Level) -> bool {
        if *held >= want {
            return true;
        }
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            let (mut shared, mut writer) = unpack(cur);
            let mut next_held = *held;
            let mut ok = true;

            if next_held == Level::None {
                if writer == Level::Pending as u8 || writer == Level::Exclusive as u8 {
                    return false;
                }
                shared = shared.checked_add(1).expect("shared lock count overflow");
                next_held = Level::Shared;
            }
            if want > Level::Shared {
                if next_held == Level::Shared {
                    if writer != 0 {
                        ok = false;
                    } else {
                        next_held = Level::Reserved;
                        writer = Level::Reserved as u8;
                    }
                }
                if ok && want > Level::Reserved {
                    next_held = match shared {
                        1 => Level::Exclusive,
                        _ => Level::Pending,
                    };
                    writer = next_held as u8;
                    ok = next_held == Level::Exclusive;
                }
            }

            let next = pack(shared, writer);
            if next == cur {
                *held = next_held;
                return ok;
            }
            match self.0.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    *held = next_held;
                    return ok;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Lowers `held` to `want`, shared or none.
    pub fn unlock(&self, held: &mut Level, want: Level) {
        assert!(want <= Level::Shared, "unlocking to {want:?}");
        if *held <= want {
            return;
        }
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            let (mut shared, mut writer) = unpack(cur);
            let mut next_held = *held;
            if next_held > Level::Shared {
                writer = 0;
                next_held = Level::Shared;
            }
            if want == Level::None && next_held == Level::Shared {
                shared = shared.checked_sub(1).expect("shared lock underflow");
                next_held = Level::None;
            }
            let next = pack(shared, writer);
            match self.0.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    *held = next_held;
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Whether a connection holds a lock of the database past shared.
    #[inline]
    pub fn reserved(&self) -> bool {
        (self.0.load(Ordering::Acquire) >> WRITER_SHIFT) != 0
    }
}
