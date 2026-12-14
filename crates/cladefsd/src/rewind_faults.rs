// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bridges safe existing `fail::fail_point!` sites across the workspace into RewindVM's
//! `/dev/rewind-cov` BUGGIFY scheduler perturbation layer (board 15731).
//!
//! Because `fail 0.5.1`'s `cfg_callback` runs a `Fn()` side-effect and returns `None` (continuing
//! normal execution without early return, panic, or pause), registering BUGGIFY-gated
//! `std::thread::yield_now()` callbacks turns dozens of existing protocol checkpoints into
//! deterministic scheduling perturbation seams under `rewind cluster explore --config=rewind-sancov`.
//!
//! Excluded intentionally:
//! - `crashpoint!` sites (`migration::let_go`, `migration::renamed`)
//! - custom-argument / dynamic-name failpoints (`wal::start`, `cladefsd::most_answer`,
//!   `peers::formats`, `cladefsd::service::*`, server version errno hooks)
//! - startup / diagnostic / panic-only failpoints (`cladefsd::bound`, `cladefsd::http::route`,
//!   `cladefsd::pprof::profile`, `cladefsd::health_reporter_gone`)
//! - crate-local error failpoints already bridged directly to real error returns in
//!   `bucket_cell::failpoint!` and `local_cell::upload::failing!`.

/// Safe existing `fail::fail_point!` sites bridged to RewindVM BUGGIFY `std::thread::yield_now()`
/// callbacks.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
const SAFE_YIELD_FAILPOINTS: &[&str] = &[
    // local_cell (18)
    "pages::closed",
    "dir::renaming",
    "dir::claim_waits",
    "cell::looking_ahead",
    "cell::closing",
    "version::committed",
    "relocate::write",
    "segments::making_durable",
    "segments::framing",
    "framing::spawn_packer",
    "framing::packing_ahead",
    "delete::cell",
    "local_cell::sync_parent_after_rmdir",
    "deferral::settle",
    "upload::stopped",
    "upload::turn",
    "upload::checkpointing",
    "upload::relocating",
    // bucket_cell non-macro sites (5)
    "direct::bypass",
    "local::update_checked",
    "local::update_held",
    "mirror::copying",
    "mirror::moved",
    // cladefs_core (10)
    "open_cell::closing",
    "fork::uploaded",
    "fork::recorded",
    "fork::made",
    "delete::elsewhere",
    "extents::public_cells",
    "cell_dir::inherit_public",
    "ephemeral_host::accepted_renamed",
    "slabs::memory_object",
    "collect::pass",
    // cladefs_wire (3)
    "client::requests_failed",
    "memory_cell::spawn_mapper",
    "memory_cell::mapping",
    // cladefsd (8)
    "cladefsd::import",
    "cladefsd::fork_uploaded",
    "cladefsd::forked",
    "migration::marking",
    "migration::file_unanswered",
    "migration::writing",
    "migration::accepting",
    "migration::noting_taken",
];

/// Installs RewindVM BUGGIFY scheduling-perturbation callbacks on safe existing `fail_point!`
/// sites. Zero-cost no-op outside `--config=rewind-sancov` Linux daemon builds (including all
/// production builds and unit/madsim tests).
#[cfg(not(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing")))))]
#[inline(always)]
pub fn install() {}

/// Installs RewindVM BUGGIFY scheduling-perturbation callbacks on safe existing `fail_point!`
/// sites once per process when `fail` is built with its `failpoints` feature
/// (`--//tools/bazel:failpoints=true` in Bazel or `--features failpoints` in Cargo).
///
/// Any failpoint already explicitly configured via `FAILPOINTS` or `CLADEFS_FAULT_SEED` is left
/// untouched.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn install() {
    if !fail::has_failpoints() {
        return;
    }
    // The fault handler is installed once per process.
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let existing: std::collections::HashSet<String> =
            fail::list().into_iter().map(|(name, _)| name).collect();
        let mut registered = 0usize;
        for &name in SAFE_YIELD_FAILPOINTS {
            if existing.contains(name) {
                continue;
            }
            if let Err(err) = fail::cfg_callback(name, move || {
                bucket_cell::buggify::maybe_yield_sync(name);
            }) {
                log::warn!("cladefsd: rewind_faults failed to bridge failpoint {name}: {err}");
            } else {
                registered += 1;
            }
        }
        log::info!(
            "cladefsd: rewind_faults bridged {registered}/{} failpoints to RewindVM BUGGIFY",
            SAFE_YIELD_FAILPOINTS.len()
        );
    });
}
