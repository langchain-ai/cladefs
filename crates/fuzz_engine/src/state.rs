// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Protocol-state, numeric guidance (`MaxFrontier`), explicit probe, and Antithesis-style
//! `sometimes!` feedback beside SanCov's edges.
//!
//! Combines:
//! - Discrete abstract protocol states and transitions (`StateTrace::observe`,
//!   `StateTrace::observe_transition`) with per-step discovery timestamps (`set_step`) for
//!   prefix-preserving tail branching.
//! - Explicit AFL-bucketed probes (`observe_probe`) so named protocol checkpoints retain full
//!   8-bit hit-count bucketing even when SanCov edges run in `EdgeBuckets::Presence` mode.
//! - Continuous numeric guidance (`observe_max`, Antithesis `guidance::maximize` / Falsum
//!   `MaxFrontier` Pareto skyline `(value, at_step)`) with trivial-counter suppression.
//! - Antithesis `sometimes!` reachability tracking (`observe_sometimes`) so unhit reachability
//!   goals are prioritized and reported.
//!
//! Bounded and deterministic: fixed FNV-1a hashing ensures identical exploration per seed.

use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};

/// The abstract states, probes, numeric guidance watermarks, and `sometimes!` evaluations one
/// execution recorded.
#[derive(Debug, Default)]
pub struct StateTrace {
    current_step: usize,
    features: Vec<(u64, usize)>,
    /// `(key_hash, peak_value, earliest_step_at_peak)`.
    max_values: BTreeMap<u64, (u64, usize)>,
    /// `id -> (any_reached, any_passed, earliest_passed_step)`.
    sometimes: BTreeMap<&'static str, (bool, bool, usize)>,
}

impl StateTrace {
    /// The most discrete state tuples one execution records; those past it are dropped.
    pub const MAX_PER_EXEC: usize = 1024;
    /// Cap on distinct numeric guidance keys recorded per execution.
    pub const MAX_GUIDANCE_KEYS: usize = 128;

    /// Sets the current operation/step index (`0..`) so newly observed states and watermarks
    /// record the exact step at which they were first reached (for prefix-preserving branching).
    #[inline]
    pub fn set_step(&mut self, step: usize) {
        self.current_step = step;
    }

    /// Returns the current step index.
    #[inline]
    pub fn step(&self) -> usize {
        self.current_step
    }

    /// Records that this execution reached `state` at the current step.
    pub fn observe(&mut self, state: impl Hash) {
        if self.features.len() < Self::MAX_PER_EXEC {
            self.features.push((feature_of(&state), self.current_step));
        }
    }

    /// Records the transition from `from` to `to` at the current step.
    pub fn observe_transition(&mut self, from: impl Hash, to: impl Hash) {
        self.observe((TRANSITION, feature_of(&from), feature_of(&to)));
    }

    /// Records an explicit named probe with full 8-bit AFL hit-count bucketing (preserved even
    /// when SanCov edges use `EdgeBuckets::Presence`).
    pub fn observe_probe(&mut self, key: impl Hash, count: u64) {
        if count == 0 {
            return;
        }
        let bucket = afl_bucket_u64(count);
        self.observe((PROBE_TAG, feature_of(&key), bucket));
    }

    /// Records a continuous numeric progress watermark (`guidance::maximize` / `probe_max`):
    /// higher values (and equal values reached at an earlier step) guide the Pareto frontier.
    pub fn observe_max(&mut self, key: impl Hash, value: u64) {
        if value == 0 {
            return;
        }
        let h = feature_of(&key);
        let step = self.current_step;
        if let Some((peak, at_step)) = self.max_values.get_mut(&h) {
            if value > *peak {
                *peak = value;
                *at_step = step;
            } else if value == *peak && step < *at_step {
                *at_step = step;
            }
        } else if self.max_values.len() < Self::MAX_GUIDANCE_KEYS {
            self.max_values.insert(h, (value, step));
        }
    }

    /// Records an Antithesis-style `sometimes!(cond, id)` evaluation.
    pub fn observe_sometimes(&mut self, id: &'static str, cond: bool) {
        let step = self.current_step;
        let entry = self.sometimes.entry(id).or_insert((false, false, usize::MAX));
        entry.0 = true;
        if cond {
            if !entry.1 {
                entry.1 = true;
                entry.2 = step;
            }
            self.observe((SOMETIMES_PASS_TAG, id));
        }
    }

    /// Takes the trace's distinct `(feature_hash, earliest_step)` pairs sorted by hash.
    fn take_features(&mut self) -> Vec<(u64, usize)> {
        let mut raw = std::mem::take(&mut self.features);
        raw.sort_unstable_by_key(|&(h, step)| (h, step));
        let mut out: Vec<(u64, usize)> = Vec::with_capacity(raw.len());
        for (h, step) in raw {
            if out.last().is_some_and(|&(prev_h, _)| prev_h == h) {
                continue;
            }
            out.push((h, step));
        }
        out
    }

    fn take_max_values(&mut self) -> Vec<(u64, u64, usize)> {
        std::mem::take(&mut self.max_values)
            .into_iter()
            .map(|(h, (val, step))| (h, val, step))
            .collect()
    }

    fn take_sometimes(&mut self) -> Vec<(&'static str, bool, bool, usize)> {
        std::mem::take(&mut self.sometimes)
            .into_iter()
            .map(|(id, (reached, passed, step))| (id, reached, passed, step))
            .collect()
    }

    /// Resets the step counter and clears any leftover observations.
    pub(crate) fn reset(&mut self) {
        self.current_step = 0;
        self.features.clear();
        self.max_values.clear();
        self.sometimes.clear();
    }
}

const TRANSITION: u8 = 0xa5;
const PROBE_TAG: u8 = 0xb6;
const SOMETIMES_PASS_TAG: u8 = 0xc7;

const fn afl_bucket_u64(hits: u64) -> u8 {
    match hits {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4..=7 => 4,
        8..=15 => 5,
        16..=31 => 6,
        32..=127 => 7,
        _ => 8,
    }
}

fn feature_of(state: &impl Hash) -> u64 {
    let mut hasher = Fnv64::default();
    state.hash(&mut hasher);
    hasher.finish()
}

/// FNV-1a 64: fixed, unkeyed, the same on every run (`std`'s `RandomState` is neither).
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

/// Harvested state/probe/guidance novelty from a single execution.
pub(crate) struct StateHarvest {
    pub new_states: usize,
    pub state_set: Vec<u64>,
    pub earliest_new_step: Option<usize>,
    pub max_values: Vec<(u64, u64, usize)>,
    pub sometimes: Vec<(&'static str, bool, bool, usize)>,
}

/// Every state tuple the run has seen, with hit counts for rarity-weighted scheduling.
#[derive(Debug)]
pub(crate) struct StateMap {
    hits: HashMap<u64, u32>,
    cap: usize,
}

impl StateMap {
    pub(crate) fn new(cap: usize) -> Self {
        Self { hits: HashMap::new(), cap }
    }

    /// Counts the execution whose trace is `trace`, emptying it, and returns its new-state count,
    /// distinct sorted state hashes, earliest discovery step among newly discovered states, and
    /// captured numeric guidance / `sometimes!` observations.
    pub(crate) fn harvest(&mut self, trace: &mut StateTrace) -> StateHarvest {
        let pairs = trace.take_features();
        let max_values = trace.take_max_values();
        let sometimes = trace.take_sometimes();
        trace.current_step = 0;

        let mut new_states = 0usize;
        let mut earliest_new_step: Option<usize> = None;
        let mut state_set = Vec::with_capacity(pairs.len());
        for (feature, step) in pairs {
            state_set.push(feature);
            if let Some(hits) = self.hits.get_mut(&feature) {
                *hits = hits.saturating_add(1);
            } else if self.hits.len() < self.cap {
                self.hits.insert(feature, 1);
                new_states += 1;
                earliest_new_step = Some(earliest_new_step.map_or(step, |cur| cur.min(step)));
            }
        }
        StateHarvest { new_states, state_set, earliest_new_step, max_values, sometimes }
    }

    /// How rare the rarest of `features` is: the fewest executions that reached any of them.
    pub(crate) fn rarity(&self, features: &[u64]) -> Option<u32> {
        features.iter().filter_map(|f| self.hits.get(f).copied()).min()
    }

    pub(crate) fn len(&self) -> usize {
        self.hits.len()
    }
}

/// One Pareto-optimal `(value, at_step)` stepping stone for a `observe_max` guidance key
/// (adapted from Falsum's `MaxFrontier`).
#[derive(Clone, Debug)]
pub(crate) struct MaxPoint {
    pub value: u64,
    pub entry: usize,
    pub at_step: usize,
    pub picks: u32,
}

const MAX_SKYLINE_LEN: usize = 16;

/// Pareto skyline of `(value, at_step)` for one continuous guidance probe, sorted by strictly
/// increasing `value` and strictly increasing `at_step`. Earlier stepping stones leave more
/// operation runway when the peak sits near the end of a tape.
#[derive(Clone, Debug, Default)]
pub(crate) struct MaxFrontier {
    pub skyline: Vec<MaxPoint>,
    pub improvements: u64,
    pub seed_improvements: u64,
    pub runs_at_best: u64,
    pub wins: f64,
}

impl MaxFrontier {
    pub(crate) fn best_value(&self) -> u64 {
        self.skyline.last().map_or(0, |p| p.value)
    }

    pub(crate) fn best_picks(&self) -> u32 {
        self.skyline.last().map_or(0, |p| p.picks)
    }

    /// Returns `(admits, strict_new_peak)` without mutating the skyline.
    pub(crate) fn classifies(&self, value: u64, at_step: usize) -> (bool, bool) {
        let best = self.best_value();
        if value > best {
            return (true, true);
        }
        let dominated =
            self.skyline.iter().any(|p| p.value >= value && p.at_step <= at_step.saturating_add(1));
        if dominated {
            return (false, false);
        }
        (self.runs_at_best <= 8, false)
    }

    pub(crate) fn is_milestone(old_best: u64, new_val: u64) -> bool {
        new_val > old_best && (old_best < 16 || new_val >= old_best.saturating_add(old_best / 4))
    }

    pub(crate) fn insert(&mut self, value: u64, entry: usize, at_step: usize, is_seed: bool) {
        let old_best = self.best_value();
        let strict = value > old_best;
        let milestone = Self::is_milestone(old_best, value);
        let init_picks = if strict && !milestone { self.best_picks() / 2 } else { 0 };
        self.skyline.retain(|p| !(p.value <= value && p.at_step >= at_step));
        self.skyline.push(MaxPoint { value, entry, at_step, picks: init_picks });
        self.skyline.sort_unstable_by_key(|p| (p.value, p.at_step));
        if self.skyline.len() > MAX_SKYLINE_LEN
            && let Some(drop_idx) = (0..self.skyline.len() - 1)
                .min_by_key(|&i| self.skyline[i + 1].value.saturating_sub(self.skyline[i].value))
        {
            self.skyline.remove(drop_idx);
        }
        if strict {
            self.improvements += 1;
            if is_seed {
                self.seed_improvements += 1;
            }
            self.runs_at_best = 1;
        }
    }

    pub(crate) fn is_trivial_counter(&self, seed_runs: u64) -> bool {
        self.seed_improvements >= 6 && self.seed_improvements * 2 > seed_runs
    }
}

/// Campaign-wide Antithesis `sometimes!` reachability summary.
#[derive(Clone, Debug, Default)]
pub(crate) struct SometimesTracker {
    /// `id -> (reached_runs, passed_runs)`.
    pub sites: BTreeMap<&'static str, (u64, u64)>,
}

impl SometimesTracker {
    pub(crate) fn record(&mut self, obs: &[(&'static str, bool, bool, usize)]) -> Option<usize> {
        let mut first_pass_step: Option<usize> = None;
        for &(id, reached, passed, step) in obs {
            let entry = self.sites.entry(id).or_default();
            if reached {
                entry.0 = entry.0.saturating_add(1);
            }
            if passed {
                if entry.1 == 0 {
                    first_pass_step = Some(first_pass_step.map_or(step, |cur| cur.min(step)));
                }
                entry.1 = entry.1.saturating_add(1);
            }
        }
        first_pass_step
    }

    pub(crate) fn summary(&self) -> (usize, usize) {
        let total = self.sites.len();
        let passed = self.sites.values().filter(|&&(_, p)| p > 0).count();
        (passed, total)
    }
}
