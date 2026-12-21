// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bazel-native coverage-guided fuzzing engine for `cladefs`.
//!
//! When built with `--config=fuzz`, workspace crates are instrumented by LLVM's `sancov-module`
//! pass with 8-bit inline edge counters and comparison tracing (`trace-compares`), while this
//! crate stays uninstrumented and implements the SanCov C ABI hooks, AFL-style hit-count
//! bucketing, CmpLog input-to-state (I2S) solving, havoc/splice mutation, per-input heap
//! budgeting ([`BoundedAlloc`]), a per-input time bound ([`FuzzConfig::input_timeout`]), and
//! automatic crash minimization. A target can also report protocol states and transitions
//! through [`run_stateful`] and [`StateTrace`].
//!
//! Without `--config=fuzz` (ordinary `bazel test`), the same harnesses replay every seed corpus
//! file and run a short deterministic mutation smoke pass so every fuzz target stays green and
//! regression-tested in standard CI runs.

pub mod alloc;
pub mod cursor;
pub mod engine;
pub mod mutator;
pub mod running;
pub mod sancov;
pub mod state;

pub use alloc::{BoundedAlloc, HeapGuard};
pub use cursor::InputCursor;
pub use engine::{FuzzConfig, FuzzStats, RecordLayout, run, run_stateful, run_with_fixup};
pub use running::Running;
pub use sancov::{CoverageMap, EdgeBuckets, sancov_active};
pub use state::StateTrace;
