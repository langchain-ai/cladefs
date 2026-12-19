// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Confinement: what a host process that parses a tenant's input does to itself, and what a
//! process does to a child it spawns (board 17799).
//!
//! A host runs every tenant's processes side by side, often as one user: a compromised process
//! must reach no other tenant's data, none of the daemon's bucket or KMS credentials, and nothing
//! else of the host's. Two halves:
//!
//! - **A child is given only what its parent hands it** ([`spawn::Spawn`]): an environment of
//!   [`spawn::CHILD_ENV`] alone (diagnostics, never a credential) and what the caller adds, the
//!   descriptors it passes and its standard streams (every other descriptor closes on `exec`), no
//!   new privileges, and death with its parent (`PR_SET_PDEATHSIG`), set from a thread that lives
//!   as long as the parent's process, or the one that waits for it.
//! - **A process confines itself** ([`confine`], Linux) once its files are open and before it
//!   reads a tenant's input: every thread of it is held, for good, to its [`Role`]'s seccomp
//!   allowlist. A role names no call that takes a path, makes a socket but an `AF_UNIX` stream
//!   or sequenced-packet pair (a datagram one sends wherever an address names), connects, starts
//!   a process or runs a program, or reaches another process but through a pidfd it holds; a
//!   call of another architecture kills the process. A refused call fails with
//!   `EPERM`, and the process says so on its standard error, once for each call
//!   ([`REFUSAL_MARKER`]): an allowlist too tight for a rare path is then an error there, not an
//!   outage, and is seen. With [`STRICT_ENV`] set (every test's environment), a refused call
//!   kills the process instead, so that every test running a confined process checks its
//!   allowlist. The opens the C library makes for itself and expects refused (glibc's `malloc`
//!   asking `/proc/sys/vm/overcommit_memory`) are refused quietly, strict or not.
//!
//! Before confining itself, a process that was handed descriptors it was not told of closes them
//! ([`close_inherited`]). Confinement fails hard: a process never runs on unconfined because
//! confining it failed. Only an explicit, loud opt-out of a test or a debugging session
//! (`--unconfined`) skips it.
//!
//! Not used, and why: Landlock restricts the thread that applies it and those it starts later,
//! not threads already running, and these processes confine themselves once their threads are
//! running; unprivileged user (and so mount and network) namespaces are refused by jailers and by
//! hosts that restrict them. Neither would refuse what the allowlist does not already: it names
//! no call that takes a path or opens a connection.

#[cfg(target_os = "linux")]
mod fds;
#[cfg(target_os = "linux")]
mod filter;
#[cfg(target_os = "linux")]
mod role;
pub mod spawn;
#[cfg(target_os = "linux")]
mod trap;

#[cfg(target_os = "linux")]
pub use fds::close_inherited;
#[cfg(target_os = "linux")]
pub use role::{Role, confine};

/// What a confined process writes to its standard error when it refuses a call, before the
/// call's number and its first two arguments: `confine: refused system call 16 (0x1, 0x5401)`.
pub const REFUSAL_MARKER: &str = "confine: refused system call ";

/// Set (to anything) in a process's environment, a call its confinement refuses kills it rather
/// than failing with `EPERM`: tests set it, so that an allowlist too tight for a path they take
/// fails them. Children are given it ([`spawn::CHILD_ENV`]).
pub const STRICT_ENV: &str = "CLADEFS_CONFINE_STRICT";
