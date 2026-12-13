// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: transient faults for tests (board 15000). A host's trouble rarely lasts: its
//! descriptors run out as another process opens many, its disk fills and is freed, its network
//! drops for a minute. What cladefs must do is get over it, with no restart, once it ends. These
//! make a test's system calls fail as such a host's do, for a fault window the test bounds, and then
//! answer again, through every layer production runs: nothing in production code knows of them.
//!
//! - [`seccomp`]: seccomp programs and their listeners, which a test's filters are made of: a call
//!   refused for good ([`seccomp::refuse_system_call`]), or each one asked about
//!   ([`seccomp::Listener`]).
//! - [`syscalls`]: an [`syscalls::Injector`], which fails the calls a [`syscalls::Rule`] names, as
//!   often as it says, while its [`syscalls::FaultWindow`] lasts: descriptors out (`EMFILE`, `ENFILE`,
//!   `ENOBUFS`, `ENOMEM`), a disk full or failing (`ENOSPC`, `EIO`).
//!
//! The bucket's own faults, a proxy in front of an S3 server, are `bucket_cell::fault_proxy`'s.

#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod syscalls;

/// The seed a test's faults are drawn from: `CLADEFS_FAULT_SEED`'s, to replay a run, or one of
/// this run's own; printed, so that a failing run can be replayed.
pub fn seed() -> u64 {
    let seed = match std::env::var("CLADEFS_FAULT_SEED") {
        Ok(seed) => seed.parse().unwrap_or_else(|_| panic!("CLADEFS_FAULT_SEED={seed}: no u64")),
        // Without an explicit seed this harness chooses and reports one.
        Err(_) => {
            // A run's own: its time and process, mixed.
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            let nanos = now.map_or(0, |now| now.as_nanos() as u64);
            Rng::new(nanos ^ u64::from(std::process::id()).rotate_left(32)).next()
        }
    };
    eprintln!("fault injection: CLADEFS_FAULT_SEED={seed}");
    seed
}

/// SplitMix64: a small generator of the faults' draws, the same from a seed on every host.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A draw in `range`, which holds one at least.
    pub fn below(&mut self, range: std::ops::Range<u64>) -> u64 {
        assert!(range.start < range.end, "{range:?} holds nothing");
        range.start + self.next() % (range.end - range.start)
    }

    /// Whether a draw of chance `odds`, out of 1, comes up.
    pub fn chance(&mut self, odds: f64) -> bool {
        ((self.next() >> 11) as f64 / (1u64 << 53) as f64) < odds
    }

    /// One of `items`, which holds one at least.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(0..items.len() as u64) as usize]
    }
}
