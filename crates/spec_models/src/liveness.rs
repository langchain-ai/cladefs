// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Exact finite-state TLA+ liveness (`P ~> Q`) checker under weak fairness (`WF_vars`)
//! and strong fairness (`SF_vars`) constraints over a Stateright `Model`.
//!
//! Because TLA+ `[][Next]_vars` always admits stuttering steps (`s' = s`), a counterexample
//! to `P ~> Q` exists if and only if some reachable state satisfying `P && !Q` can reach either:
//! - a state `s` in `!Q` where every `WF` and `SF` constraint is disabled (infinite stuttering), or
//! - a non-trivial strongly connected component `C` contained in `!Q` in which:
//!   - every `WF_i` is either disabled at some state in `C` or taken by some non-stuttering
//!     edge inside `C`, and
//!   - every `SF_j` is either disabled at every state in `C` or taken by some non-stuttering
//!     edge inside `C`.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

use stateright::{Model, Representative};

pub type ActionPred<S, A> = Box<dyn Fn(&S, &A) -> bool>;

pub struct Fairness<S, A> {
    pub weak: Vec<ActionPred<S, A>>,
    pub strong: Vec<ActionPred<S, A>>,
}

impl<S, A> Fairness<S, A> {
    pub fn new() -> Self {
        Self { weak: Vec::new(), strong: Vec::new() }
    }

    pub fn wf(mut self, f: impl Fn(&S, &A) -> bool + 'static) -> Self {
        self.weak.push(Box::new(f));
        self
    }

    pub fn sf(mut self, f: impl Fn(&S, &A) -> bool + 'static) -> Self {
        self.strong.push(Box::new(f));
        self
    }
}

impl<S, A> Default for Fairness<S, A> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct LivenessResult {
    pub distinct_states: usize,
    pub violated: bool,
}

/// Reusable finite state graph labeled with enabled/taken fairness masks.
pub struct StateGraph<S> {
    states: Vec<S>,
    adj: Vec<Vec<(usize, u64, u64)>>,
    wf_enabled: Vec<u64>,
    sf_enabled: Vec<u64>,
    n_wf: usize,
    n_sf: usize,
}

impl<S> StateGraph<S> {
    pub fn build<M>(model: &M, fairness: &Fairness<M::State, M::Action>) -> Self
    where
        M: Model<State = S>,
        M::State: Clone + Eq + Hash,
        M::Action: Clone,
    {
        Self::build_with(model, |s| s.clone(), fairness)
    }

    pub fn build_sym<M>(model: &M, fairness: &Fairness<M::State, M::Action>) -> Self
    where
        M: Model<State = S>,
        M::State: Clone + Eq + Hash + Representative,
        M::Action: Clone,
    {
        Self::build_with(model, |s| s.representative(), fairness)
    }

    fn build_with<M>(
        model: &M,
        canon: impl Fn(&M::State) -> M::State,
        fairness: &Fairness<M::State, M::Action>,
    ) -> Self
    where
        M: Model<State = S>,
        M::State: Clone + Eq + Hash,
        M::Action: Clone,
    {
        let n_wf = fairness.weak.len();
        let n_sf = fairness.strong.len();
        assert!(n_wf <= 64 && n_sf <= 64, "at most 64 WF and 64 SF clauses");

        let mut id_of: HashMap<M::State, usize> = HashMap::new();
        let mut states: Vec<M::State> = Vec::new();
        let mut queue: VecDeque<usize> = VecDeque::new();

        for init in model.init_states() {
            if !model.within_boundary(&init) {
                continue;
            }
            let c = canon(&init);
            if let std::collections::hash_map::Entry::Vacant(e) = id_of.entry(c.clone()) {
                let id = states.len();
                e.insert(id);
                states.push(c);
                queue.push_back(id);
            }
        }

        let mut adj: Vec<Vec<(usize, u64, u64)>> = Vec::new();
        let mut wf_enabled: Vec<u64> = Vec::new();
        let mut sf_enabled: Vec<u64> = Vec::new();
        let mut actions = Vec::new();

        while let Some(u) = queue.pop_front() {
            let state = states[u].clone();
            actions.clear();
            model.actions(&state, &mut actions);
            let mut u_wf_en = 0u64;
            let mut u_sf_en = 0u64;
            let mut edges = Vec::new();

            for act in actions.drain(..) {
                let Some(next) = model.next_state(&state, act.clone()) else {
                    continue;
                };
                if !model.within_boundary(&next) {
                    continue;
                }
                let non_stutter = next != state;
                let mut wf_taken = 0u64;
                let mut sf_taken = 0u64;
                if non_stutter {
                    for (i, pred) in fairness.weak.iter().enumerate() {
                        if pred(&state, &act) {
                            wf_taken |= 1u64 << i;
                        }
                    }
                    for (i, pred) in fairness.strong.iter().enumerate() {
                        if pred(&state, &act) {
                            sf_taken |= 1u64 << i;
                        }
                    }
                    u_wf_en |= wf_taken;
                    u_sf_en |= sf_taken;
                }
                let c_next = canon(&next);
                let v = match id_of.entry(c_next.clone()) {
                    std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        let id = states.len();
                        e.insert(id);
                        states.push(c_next);
                        queue.push_back(id);
                        id
                    }
                };
                edges.push((v, wf_taken, sf_taken));
            }

            let cur_len = states.len();
            if adj.len() < cur_len {
                adj.resize_with(cur_len, Vec::new);
                wf_enabled.resize(cur_len, 0);
                sf_enabled.resize(cur_len, 0);
            }
            adj[u] = edges;
            wf_enabled[u] = u_wf_en;
            sf_enabled[u] = u_sf_en;
        }

        let cur_len = states.len();
        adj.resize_with(cur_len, Vec::new);
        wf_enabled.resize(cur_len, 0);
        sf_enabled.resize(cur_len, 0);

        Self { states, adj, wf_enabled, sf_enabled, n_wf, n_sf }
    }

    pub fn distinct_states(&self) -> usize {
        self.states.len()
    }

    /// Checks `p(s) ~> q(s)` on this prebuilt state graph.
    pub fn check_leads_to(&self, p: impl Fn(&S) -> bool, q: impl Fn(&S) -> bool) -> LivenessResult {
        let n = self.states.len();
        let in_q: Vec<bool> = self.states.iter().map(q).collect();

        let mut active = vec![false; n];
        let mut bfs = VecDeque::new();
        for u in 0..n {
            if !in_q[u] && p(&self.states[u]) {
                active[u] = true;
                bfs.push_back(u);
            }
        }
        while let Some(u) = bfs.pop_front() {
            for &(v, _, _) in &self.adj[u] {
                if !in_q[v] && !active[v] {
                    active[v] = true;
                    bfs.push_back(v);
                }
            }
        }

        for u in 0..n {
            if active[u] && self.wf_enabled[u] == 0 && self.sf_enabled[u] == 0 {
                return LivenessResult { distinct_states: n, violated: true };
            }
        }

        let initial_nodes: Vec<usize> = (0..n).filter(|&u| active[u]).collect();
        let violated = has_fair_scc(
            &initial_nodes,
            &self.adj,
            &self.wf_enabled,
            &self.sf_enabled,
            self.n_wf,
            self.n_sf,
            n,
        );

        LivenessResult { distinct_states: n, violated }
    }
}

/// Checks `p(s) ~> q(s)` on the finite state graph of `model` under `fairness`.
pub fn check_leads_to<M>(
    model: &M,
    p: impl Fn(&M::State) -> bool,
    q: impl Fn(&M::State) -> bool,
    fairness: &Fairness<M::State, M::Action>,
) -> LivenessResult
where
    M: Model,
    M::State: Clone + Eq + Hash,
    M::Action: Clone,
{
    StateGraph::build(model, fairness).check_leads_to(p, q)
}

/// Symmetry-reduced variant of `check_leads_to` using `Representative::representative`.
pub fn check_leads_to_sym<M>(
    model: &M,
    p: impl Fn(&M::State) -> bool,
    q: impl Fn(&M::State) -> bool,
    fairness: &Fairness<M::State, M::Action>,
) -> LivenessResult
where
    M: Model,
    M::State: Clone + Eq + Hash + Representative,
    M::Action: Clone,
{
    StateGraph::build_sym(model, fairness).check_leads_to(p, q)
}

fn has_fair_scc(
    initial_nodes: &[usize],
    adj: &[Vec<(usize, u64, u64)>],
    wf_enabled: &[u64],
    sf_enabled: &[u64],
    n_wf: usize,
    n_sf: usize,
    total_n: usize,
) -> bool {
    let wf_all = if n_wf == 64 { u64::MAX } else { (1u64 << n_wf) - 1 };
    let sf_all = if n_sf == 64 { u64::MAX } else { (1u64 << n_sf) - 1 };

    let mut worklist: Vec<Vec<usize>> = vec![initial_nodes.to_vec()];
    let mut allowed = vec![false; total_n];
    let mut in_scc = vec![false; total_n];

    let mut index = vec![0u32; total_n];
    let mut lowlink = vec![0u32; total_n];
    let mut on_stack = vec![false; total_n];

    while let Some(nodes) = worklist.pop() {
        if nodes.is_empty() {
            continue;
        }
        for &u in &nodes {
            allowed[u] = true;
            index[u] = 0;
            on_stack[u] = false;
        }

        let sccs = tarjan_sccs(&nodes, adj, &allowed, &mut index, &mut lowlink, &mut on_stack);

        for &u in &nodes {
            allowed[u] = false;
        }

        for scc in sccs {
            for &u in &scc {
                in_scc[u] = true;
            }

            let mut has_internal_edge = false;
            let mut wf_always_en = wf_all;
            let mut sf_some_en = 0u64;
            let mut wf_taken = 0u64;
            let mut sf_taken = 0u64;

            for &u in &scc {
                wf_always_en &= wf_enabled[u];
                sf_some_en |= sf_enabled[u];
                for &(v, w_t, s_t) in &adj[u] {
                    if in_scc[v] {
                        has_internal_edge = true;
                        wf_taken |= w_t;
                        sf_taken |= s_t;
                    }
                }
            }

            for &u in &scc {
                in_scc[u] = false;
            }

            if !has_internal_edge {
                continue;
            }

            let bad_wf = wf_always_en & !wf_taken;
            if bad_wf != 0 {
                continue;
            }

            let bad_sf = (sf_some_en & sf_all) & !sf_taken;
            if bad_sf == 0 {
                return true;
            }

            let reduced: Vec<usize> =
                scc.into_iter().filter(|&u| (sf_enabled[u] & bad_sf) == 0).collect();
            if !reduced.is_empty() {
                worklist.push(reduced);
            }
        }
    }
    false
}

/// Iterative Tarjan SCC algorithm on the induced subgraph of `nodes` (marked in `allowed`).
fn tarjan_sccs(
    nodes: &[usize],
    adj: &[Vec<(usize, u64, u64)>],
    allowed: &[bool],
    index: &mut [u32],
    lowlink: &mut [u32],
    on_stack: &mut [bool],
) -> Vec<Vec<usize>> {
    let mut next_index = 1u32;
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for &start in nodes {
        if index[start] != 0 {
            continue;
        }
        index[start] = next_index;
        lowlink[start] = next_index;
        next_index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((u, edge_idx)) = call_stack.last_mut() {
            let u = *u;
            if *edge_idx < adj[u].len() {
                let v = adj[u][*edge_idx].0;
                *edge_idx += 1;
                if !allowed[v] {
                    continue;
                }
                if index[v] == 0 {
                    index[v] = next_index;
                    lowlink[v] = next_index;
                    next_index += 1;
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    call_stack.push((v, 0));
                } else if on_stack[v] {
                    lowlink[u] = lowlink[u].min(index[v]);
                }
            } else {
                call_stack.pop();
                if lowlink[u] == index[u] {
                    let mut scc = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        scc.push(w);
                        if w == u {
                            break;
                        }
                    }
                    sccs.push(scc);
                }
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[u]);
                }
            }
        }
    }
    sccs
}
