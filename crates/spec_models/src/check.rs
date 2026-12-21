// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Shared Stateright verification helpers for intact models, single-invariant
//! mutations, and reachability witnesses.

use std::fmt::Debug;
use std::hash::Hash;
use std::sync::OnceLock;
use std::time::Instant;

use stateright::{Checker, Model, Property, Representative};

fn trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("SPEC_MODELS_TRACE").is_some())
}

/// Wraps a `Model` so only a single property is registered.
///
/// For mutations (`Property::always`) and reachability witnesses (`Property::sometimes`),
/// registering only the target property lets Stateright stop immediately on the first
/// discovery instead of exhausting the rest of the state space.
pub struct SingleProp<M: Model> {
    pub inner: M,
    pub prop: fn() -> Property<Self>,
}

impl<M: Model> Model for SingleProp<M> {
    type State = M::State;
    type Action = M::Action;

    fn init_states(&self) -> Vec<Self::State> {
        self.inner.init_states()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        self.inner.actions(state, actions);
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        self.inner.next_state(last_state, action)
    }

    fn within_boundary(&self, state: &Self::State) -> bool {
        self.inner.within_boundary(state)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![(self.prop)()]
    }
}

/// Dynamic single-property wrapper for closures / parameterized checks.
pub struct DynSingleProp<M: Model, F> {
    pub inner: M,
    pub name: &'static str,
    pub is_sometimes: bool,
    pub pred: F,
}

impl<M, F> Model for DynSingleProp<M, F>
where
    M: Model,
    F: Fn(&M, &M::State) -> bool + Send + Sync + 'static,
{
    type State = M::State;
    type Action = M::Action;

    fn init_states(&self) -> Vec<Self::State> {
        self.inner.init_states()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        self.inner.actions(state, actions);
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        self.inner.next_state(last_state, action)
    }

    fn within_boundary(&self, state: &Self::State) -> bool {
        self.inner.within_boundary(state)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        if self.is_sometimes {
            vec![Property::sometimes(self.name, |m: &Self, s| (m.pred)(&m.inner, s))]
        } else {
            vec![Property::always(self.name, |m: &Self, s| (m.pred)(&m.inner, s))]
        }
    }
}

pub fn default_threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

/// Exhaustively checks all invariants of an intact model using BFS and returns `(unique, total)`.
pub fn check_intact<M>(model: M, threads: usize) -> (usize, usize)
where
    M: Model + Send + Sync + 'static,
    M::State: Clone + Debug + PartialEq + Hash + Send + Sync + 'static,
    M::Action: Clone + Debug + PartialEq + Send + Sync + 'static,
{
    let t0 = Instant::now();
    let checker = model.checker().threads(threads).spawn_bfs().join();
    checker.assert_properties();
    let counts = (checker.unique_state_count(), checker.state_count());
    if trace_enabled() {
        eprintln!(
            "intact {}: {} unique, {} total in {:.3}s",
            std::any::type_name::<M>(),
            counts.0,
            counts.1,
            t0.elapsed().as_secs_f64()
        );
    }
    counts
}

/// Exhaustively checks all invariants of an intact model with symmetry / `VIEW` reduction
/// (`Representative`), using `spawn_dfs` (in `stateright 0.31`, `spawn_bfs` ignores
/// `.symmetry()`, whereas `spawn_dfs` deduplicates by `state.representative()` while
/// exploring the concrete state, matching TLC's `SYMMETRY`/`VIEW` semantics).
pub fn check_intact_sym<M>(model: M, threads: usize) -> (usize, usize)
where
    M: Model + Send + Sync + 'static,
    M::State: Clone + Debug + PartialEq + Hash + Representative + Send + Sync + 'static,
    M::Action: Clone + Debug + PartialEq + Send + Sync + 'static,
{
    let t0 = Instant::now();
    let checker = model.checker().symmetry().threads(threads).spawn_dfs().join();
    checker.assert_properties();
    let counts = (checker.unique_state_count(), checker.state_count());
    if trace_enabled() {
        eprintln!(
            "intact_sym {}: {} unique, {} total in {:.3}s",
            std::any::type_name::<M>(),
            counts.0,
            counts.1,
            t0.elapsed().as_secs_f64()
        );
    }
    counts
}

/// Verifies that a mutated model violates `expected_invariant`, stopping on first discovery
/// via multi-threaded `spawn_bfs()`.
pub fn check_mutation<M, F>(
    label: &str,
    model: M,
    expected_invariant: &'static str,
    invariant: F,
    threads: usize,
) where
    M: Model + Send + Sync + 'static,
    M::State: Clone + Debug + PartialEq + Hash + Send + Sync + 'static,
    M::Action: Clone + Debug + PartialEq + Send + Sync + 'static,
    F: Fn(&M, &M::State) -> bool + Send + Sync + 'static,
{
    let t0 = Instant::now();
    let wrapped = DynSingleProp {
        inner: model,
        name: expected_invariant,
        is_sometimes: false,
        pred: invariant,
    };
    let checker = wrapped.checker().threads(threads).spawn_bfs().join();
    assert!(
        checker.discovery(expected_invariant).is_some(),
        "mutation {label} must violate {expected_invariant}"
    );
    if trace_enabled() {
        eprintln!("mutation {label}: {:.3}s", t0.elapsed().as_secs_f64());
    }
}

/// Verifies that an intact model reaches a witness predicate, stopping on first discovery
/// via multi-threaded `spawn_bfs()`.
pub fn check_reaches<M, F>(
    label: &str,
    model: M,
    witness_name: &'static str,
    witness: F,
    threads: usize,
) where
    M: Model + Send + Sync + 'static,
    M::State: Clone + Debug + PartialEq + Hash + Send + Sync + 'static,
    M::Action: Clone + Debug + PartialEq + Send + Sync + 'static,
    F: Fn(&M, &M::State) -> bool + Send + Sync + 'static,
{
    let t0 = Instant::now();
    let wrapped =
        DynSingleProp { inner: model, name: witness_name, is_sometimes: true, pred: witness };
    let checker = wrapped.checker().threads(threads).spawn_bfs().join();
    assert!(
        checker.discovery(witness_name).is_some(),
        "reachability witness {label} ({witness_name}) was never reached"
    );
    if trace_enabled() {
        eprintln!("reaches {label}: {:.3}s", t0.elapsed().as_secs_f64());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    struct Pair([bool; 2]);

    impl Representative for Pair {
        fn representative(&self) -> Self {
            let mut bits = self.0;
            bits.sort_unstable();
            Self(bits)
        }
    }

    struct FlipModel;

    impl Model for FlipModel {
        type State = Pair;
        type Action = usize;

        fn init_states(&self) -> Vec<Self::State> {
            vec![Pair([false, false])]
        }

        fn actions(&self, _state: &Self::State, actions: &mut Vec<Self::Action>) {
            actions.push(0);
            actions.push(1);
        }

        fn next_state(
            &self,
            last_state: &Self::State,
            action: Self::Action,
        ) -> Option<Self::State> {
            let mut next = *last_state;
            next.0[action] = !next.0[action];
            Some(next)
        }

        fn properties(&self) -> Vec<Property<Self>> {
            vec![Property::always("Trivial", |_, _| true)]
        }
    }

    #[test]
    fn symmetry_reduces_unique_states() {
        let (unreduced, _) = check_intact(FlipModel, 1);
        let (reduced, _) = check_intact_sym(FlipModel, 1);
        assert_eq!(unreduced, 4);
        assert_eq!(reduced, 3, "check_intact_sym must deduplicate by Representative");
    }
}
