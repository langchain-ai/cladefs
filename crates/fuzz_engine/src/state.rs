// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! State-novelty feedback: the abstract protocol states a target says it passed through, beside
//! SanCov's edges.
//!
//! Edges say which code ran; they don't say in which combination of states and failures it ran.
//! A handoff of a cell holding unsure extents during a bucket fault window runs the same edges as
//! one of a clean cell with the bucket healthy, so edge feedback alone keeps neither input for the
//! difference. A target that knows its protocol names the states that matter ([`StateTrace::
//! observe`]: a tuple of an operation, its outcome, the model's abstract state before and after,
//! the failures in force), and the engine keeps an input that reached a tuple no earlier input
//! did, as it keeps one that reached a new edge. Each tuple's count of executions reaching it
//! steers the corpus's scheduling toward the inputs holding the rarest ones ([`StateMap::rarity`]).
//!
//! Bounded and deterministic: a trace holds at most [`StateTrace::MAX_PER_EXEC`] tuples, the map at
//! most its cap (past which nothing new counts as novel), and tuples are hashed with a fixed
//! FNV-1a, so that one seed explores the same way on every run.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};

/// The abstract states one execution passed through, as hashes of the tuples its target observed.
#[derive(Debug, Default)]
pub struct StateTrace {
    features: Vec<u64>,
}

impl StateTrace {
    /// The most tuples one execution records; those observed past it are dropped, the first kept.
    pub const MAX_PER_EXEC: usize = 1024;

    /// Records that this execution reached `state`: any hashable tuple naming the abstract state,
    /// small enough that executions meaningfully share it (a kind of state, not a byte count).
    pub fn observe(&mut self, state: impl Hash) {
        if self.features.len() < Self::MAX_PER_EXEC {
            self.features.push(feature_of(&state));
        }
    }

    /// Records the transition from `from` to `to`, a tuple of its own: the pair's novelty is a new
    /// sequence of states, though each alone was seen before.
    pub fn observe_transition(&mut self, from: impl Hash, to: impl Hash) {
        self.observe((TRANSITION, feature_of(&from), feature_of(&to)));
    }

    /// Takes the trace's distinct tuples, sorted, leaving it empty for the next execution.
    fn take(&mut self) -> Vec<u64> {
        let mut features = std::mem::take(&mut self.features);
        features.sort_unstable();
        features.dedup();
        features
    }
}

/// Tags a transition's tuple apart from any state tuple of the same two hashes.
const TRANSITION: u8 = 0xa5;

fn feature_of(state: &impl Hash) -> u64 {
    let mut hasher = Fnv64::default();
    state.hash(&mut hasher);
    hasher.finish()
}

/// FNV-1a 64: fixed, unkeyed, the same on every run (std's `RandomState` is neither).
struct Fnv64(u64);

impl Default for Fnv64 {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for Fnv64 {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// Every state tuple the run has seen, each with the number of executions that reached it.
#[derive(Debug)]
pub(crate) struct StateMap {
    hits: HashMap<u64, u32>,
    cap: usize,
}

impl StateMap {
    pub(crate) fn new(cap: usize) -> Self {
        Self { hits: HashMap::new(), cap }
    }

    /// Counts the execution whose trace is `trace`, emptying it, and returns how many of its
    /// tuples no execution reached before, with its distinct tuples (sorted). Past the cap, a tuple
    /// not yet seen is neither counted nor novel: the map stays bounded, and the corpus with it.
    pub(crate) fn harvest(&mut self, trace: &mut StateTrace) -> (usize, Vec<u64>) {
        let features = trace.take();
        let mut new = 0;
        for &feature in &features {
            if let Some(hits) = self.hits.get_mut(&feature) {
                *hits = hits.saturating_add(1);
            } else if self.hits.len() < self.cap {
                self.hits.insert(feature, 1);
                new += 1;
            }
        }
        (new, features)
    }

    /// How rare the rarest of `features` is: the fewest executions that reached any of them
    /// (`None` for no tuple the map holds).
    pub(crate) fn rarity(&self, features: &[u64]) -> Option<u32> {
        features.iter().filter_map(|f| self.hits.get(f).copied()).min()
    }

    pub(crate) fn len(&self) -> usize {
        self.hits.len()
    }
}
