// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: a SQLite database kept straight on an extent device, with no filesystem between
//! (TASK-296): a [`Database`] on an `extent_device::Device`, registered as a SQLite VFS
//! ([`register`]).
//!
//! A SQLite cell holds one database, whose file is the cell's block device (`block_device`),
//! blocks in write-once extents, which a tree in the same extents names; a transaction is one
//! flush of the block device, one commit of the extent device. So a crash leaves the database as
//! of one of its transactions, with no journal to roll back, and what the device keeps of its
//! commits, forks and views of them, it keeps of the database too. This crate keeps what SQLite
//! needs besides: its VFS, its lock levels, and its journals in memory (`database`).
//!
//! A database may map its file into a window of memory ([`Database::open_mapped`], block_device's
//! `window`): reads copy from it, and SQLite's memory-mapped I/O reads pages there in place. On
//! Linux, `daemon` opens a database on a cell the host's extent daemon serves, whose window holds
//! the daemon's cache's pages themselves, one copy for every cell and VM on the host (TASK-300);
//! and `extension` registers a VFS of those cells, by ID, in any program's SQLite that loads this
//! crate as an extension (`sqlite_cladefs_ext`, board 16879).

// Every unsafe block says why it is sound, other threads included (TASK-444.4).
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(all(target_os = "linux", not(madsim)))]
pub mod daemon;
mod database;
#[cfg(all(target_os = "linux", not(madsim)))]
pub mod extension;
mod locks;
#[cfg(madsim)]
pub mod simulation;
mod vfs;

pub use block_device::{Contents, Failed, Options, Run, Window};
pub use database::{Database, NotFound, OneDatabase, ReadOnly};
pub use vfs::{Databases, Registration, Sqlite, register, register_permanently};
