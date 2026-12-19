// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Explicit-state Stateright protocol models for cladefs.
//!
//! Each module models one protocol along with its intact configurations,
//! rule-removal mutations (`No*`), reachability witnesses (`Reaches*`), and
//! (where applicable) exact TLA+ `WF`/`SF` liveness properties.

pub mod bucket;
pub mod buckets;
pub mod check;
pub mod dax_revocation;
pub mod ephemeral;
pub mod fdisk_reclaim;
pub mod host_migration;
pub mod liveness;
pub mod part_slabs;
pub mod placed_parts;
pub mod promote;
pub mod reader_pins;
pub mod version_readers;
pub mod wal;

pub const ALL_SPECS: &[&str] = &[
    "placed-parts",
    "fdisk-reclaim",
    "promote",
    "host-migration",
    "version-readers",
    "part-slabs",
    "dax-revocation",
    "wal",
    "reader-pins",
    "ephemeral",
    "buckets",
    "bucket",
];

pub fn run_spec(name: &str, threads: usize) {
    match name {
        "placed-parts" => placed_parts::run_all(threads),
        "fdisk-reclaim" => fdisk_reclaim::run_all(threads),
        "promote" => promote::run_all(threads),
        "host-migration" => host_migration::run_all(threads),
        "version-readers" => version_readers::run_all(threads),
        "part-slabs" => part_slabs::run_all(threads),
        "dax-revocation" => dax_revocation::run_all(threads),
        "wal" => wal::run_all(threads),
        "reader-pins" => reader_pins::run_all(threads),
        "ephemeral" => ephemeral::run_all(threads),
        "buckets" => buckets::run_all(threads),
        "bucket" => bucket::run_all(threads),
        other => panic!("unknown spec {other:?}; expected one of {ALL_SPECS:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placed_parts_model_and_mutations_hold() {
        placed_parts::run_all(check::default_threads());
    }
}
