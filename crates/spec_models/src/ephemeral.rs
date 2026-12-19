// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/ephemeral/Ephemeral.tla`.
//!
//! Covers `Ephemeral.cfg`, `EphemeralThree.cfg`, all 11 `mutations/No*.cfg`
//! rule-removal mutations, and all 5 `mutations/Reaches*.cfg` reachability
//! witnesses. `SYMMETRY HostPerms` and `VIEW View` (live-message pruning) are
//! both encoded in [`State`]'s [`Representative`] implementation and transition
//! function.

use stateright::{Model, Property, Representative};

use crate::check::{check_intact_sym, check_mutation, check_reaches};

pub const MAX_HOSTS: usize = 3;
pub const MAX_MIGRATIONS: usize = 3;
pub const MAX_COMMITS: u8 = 2;
pub const MAX_LOSSES: u8 = 2;
pub const NO_HOST: u8 = u8::MAX;

const LOG_SLOTS: usize = MAX_COMMITS as usize + 1;
const INC_SLOTS: usize = MAX_LOSSES as usize + 1;
const TOK_SLOTS: usize = 2;

/// The 11 safety and progress rules from `AllRules` in `Ephemeral.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub forks_refer_first: bool,
    pub target_refers_first: bool,
    pub source_gives_up_first: bool,
    pub source_retires_last: bool,
    pub retire_only_unheld: bool,
    pub refuse_final: bool,
    pub open_at_named: bool,
    pub remembers_accepted: bool,
    pub supersedes: bool,
    pub bound_to_prepare: bool,
    pub abort_asks_target: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        forks_refer_first: true,
        target_refers_first: true,
        source_gives_up_first: true,
        source_retires_last: true,
        retire_only_unheld: true,
        refuse_final: true,
        open_at_named: true,
        remembers_accepted: true,
        supersedes: true,
        bound_to_prepare: true,
        abort_asks_target: true,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct EphemeralModel {
    pub num_hosts: usize,
    pub max_commits: u8,
    pub max_migrations: u8,
    pub max_crashes: u8,
    pub max_losses: u8,
    pub max_passes: u8,
    pub aborts_handing: bool,
    pub rules: Rules,
}

impl EphemeralModel {
    /// Matches `specs/ephemeral/Ephemeral.cfg`.
    pub const DEFAULT: Self = Self {
        num_hosts: 2,
        max_commits: 2,
        max_migrations: 3,
        max_crashes: 1,
        max_losses: 1,
        max_passes: 2,
        aborts_handing: false,
        rules: Rules::ALL,
    };

    /// Matches `specs/ephemeral/EphemeralThree.cfg`.
    pub const THREE: Self = Self {
        num_hosts: 3,
        max_commits: 2,
        max_migrations: 2,
        max_crashes: 1,
        max_losses: 1,
        max_passes: 2,
        aborts_handing: true,
        rules: Rules::ALL,
    };

    /// Base 2-host configuration used by `No*` mutations (except
    /// `NoAbortAsksTarget` and `NoRemembersAccepted`) and `Reaches*` witnesses
    /// (except `ReachesHandOverThree`).
    pub const MUTATION_TWO: Self = Self {
        num_hosts: 2,
        max_commits: 2,
        max_migrations: 2,
        max_crashes: 1,
        max_losses: 1,
        max_passes: 2,
        aborts_handing: false,
        rules: Rules::ALL,
    };

    /// Base 3-host configuration used by `NoRemembersAccepted.cfg` and
    /// `ReachesHandOverThree.cfg`.
    pub const MUTATION_THREE: Self = Self {
        num_hosts: 3,
        max_commits: 1,
        max_migrations: 2,
        max_crashes: 0,
        max_losses: 0,
        max_passes: 1,
        aborts_handing: false,
        rules: Rules::ALL,
    };

    #[inline]
    fn serving(&self, state: &State, h: usize) -> bool {
        state.st[h] == CellState::Writer
            || (state.st[h] == CellState::Handing && !self.rules.source_gives_up_first)
    }

    #[inline]
    fn takes(&self, state: &State, t: usize, id: u8) -> bool {
        state.st[t] == CellState::None
            || (state.st[t] == CellState::Receiving && self.rules.supersedes && id > state.mig[t])
    }

    #[inline]
    fn remembers(&self, state: &State, t: usize, id: u8) -> bool {
        state.has_accepted(t, id)
            && (self.rules.remembers_accepted || state.st[t] == CellState::Writer)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Phase {
    Serving,
    Down,
    Starting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CellState {
    None,
    Forking,
    Failing,
    Early,
    Writer,
    Handing,
    Receiving,
    GaveUp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GPhase {
    Idle,
    Read,
    Listed,
}

/// Complete state of `Ephemeral.tla` for a single cell (`Cells = {c1}`) across
/// `num_hosts` (`2` or `3`) hosts.
///
/// Unused host slots (`num_hosts..MAX_HOSTS`) remain at their canonical initial
/// values so `Representative` can canonicalize host permutations in place.
/// Host-indexed fields are declared first so derived `Ord` short-circuits
/// quickly during symmetry canonicalization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct State {
    pub st: [CellState; MAX_HOSTS],
    pub phase: [Phase; MAX_HOSTS],
    pub mig: [u8; MAX_HOSTS],
    pub partner: [u8; MAX_HOSTS],
    pub log: [u8; MAX_HOSTS],
    /// Per-host bitmask of incarnation numbers `k` with `<<c1, <<h, k>>>> \in refs`.
    pub refs: [u8; MAX_HOSTS],
    pub inc: [u8; MAX_HOSTS],
    pub tok: [u8; MAX_HOSTS],
    /// Per-host bitmask of accepted migration IDs (`bit (id - 1)`).
    pub accepted: [u8; MAX_HOSTS],
    /// Per-host bitmask of incarnation numbers `k` listed by `Start(h)`.
    pub rlist: [u8; MAX_HOSTS],
    /// Per-target bitmask of `abort` message migration IDs (`bit (id - 1)`).
    pub abort_msgs: [u8; MAX_HOSTS],
    /// Per-target bitmask of `release` message migration IDs (`bit (id - 1)`).
    pub release_msgs: [u8; MAX_HOSTS],
    /// `took[h][id - 1]`: how often host `h` took migration `id` (`0..=2`).
    pub took: [[u8; MAX_MIGRATIONS]; MAX_HOSTS],
    /// `prep_msgs[from][to]`: bitmask of `prep` message migration IDs (`bit (id - 1)`).
    pub prep_msgs: [[u8; MAX_HOSTS]; MAX_HOSTS],
    /// Per-target bitmask of `req` messages keyed by `(id, k, n, tok)`.
    pub req_msgs: [u64; MAX_HOSTS],
    /// Bitmask of live `prepared` messages keyed by `(id, k, tok)`.
    pub prepared_msgs: u32,
    /// Bitmask of live `ans` messages keyed by `(id, yes)`.
    pub ans_msgs: u8,
    pub named: bool,
    pub data: bool,
    pub told: u8,
    pub forked: bool,
    pub gphase: GPhase,
    pub gnamed: bool,
    pub grefs: bool,
    pub passes: u8,
    pub crashes: u8,
    pub losses: u8,
    pub migrations: u8,
    pub handovers: u8,
    pub retired: u8,
    pub num_hosts: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    Drop,
    GcRead,
    GcList,
    GcDelete,
    ForkBegin(u8),
    ForkRead(u8),
    ForkLate(u8),
    ForkFail(u8),
    Commit(u8),
    SourcePrepares { s: u8, t: u8 },
    TargetPrepares { from: u8, to: u8, id: u8 },
    Round(u8),
    TargetAbort(u8),
    SourceLoses(u8),
    SourceAbortsHanding(u8),
    TargetHearsAbort { to: u8, id: u8 },
    Hand { s: u8, k: u8, tok: u8 },
    TargetAnswerRemembered { to: u8, id: u8 },
    TargetAnswerAccept { to: u8, id: u8 },
    TargetAnswerRefuse { to: u8, id: u8 },
    TargetAnswerNo { to: u8, id: u8 },
    SourceHears { s: u8, yes: bool },
    SourceGone(u8),
    TargetHearsRelease { to: u8, id: u8 },
    Crash(u8),
    Start(u8),
    Retire(u8),
    Lose(u8),
    Decommission { h: u8, k: u8 },
}

#[inline]
fn is_volatile(st: CellState) -> bool {
    matches!(st, CellState::Forking | CellState::Failing | CellState::Early | CellState::Receiving)
}

#[inline]
fn is_kept(st: CellState) -> bool {
    matches!(st, CellState::Handing | CellState::GaveUp)
}

#[inline]
fn is_held(st: CellState) -> bool {
    matches!(st, CellState::Writer | CellState::Handing)
}

#[inline]
fn prepared_bit(id: u8, k: u8, tok: u8) -> u32 {
    let idx = ((id - 1) as usize * INC_SLOTS + k as usize) * TOK_SLOTS + (tok - 1) as usize;
    1u32 << idx
}

#[inline]
fn req_nt_shift(id: u8, k: u8) -> usize {
    ((id - 1) as usize * INC_SLOTS + k as usize) * (LOG_SLOTS * TOK_SLOTS)
}

#[inline]
fn req_bit(id: u8, n: u8, k: u8, tok: u8) -> u64 {
    let shift = req_nt_shift(id, k) + n as usize * TOK_SLOTS + (tok - 1) as usize;
    1u64 << shift
}

#[inline]
fn ans_bit(id: u8, yes: bool) -> u8 {
    1u8 << ((id - 1) as usize * 2 + usize::from(yes))
}

#[inline]
fn has_matching_req(
    nt_bits: u64,
    log: u8,
    tok: u8,
    open_at_named: bool,
    bound_to_prepare: bool,
) -> bool {
    let mut bits = nt_bits;
    while bits != 0 {
        let idx = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        let n = (idx / TOK_SLOTS) as u8;
        let m_tok = (idx % TOK_SLOTS) as u8 + 1;
        if (!open_at_named || log == n) && (!bound_to_prepare || tok == m_tok) {
            return true;
        }
    }
    false
}

impl State {
    #[inline]
    fn add_ref(&mut self, h: usize) {
        self.refs[h] |= 1u8 << self.inc[h];
    }

    #[inline]
    fn remove_ref(&mut self, h: usize) {
        self.refs[h] &= !(1u8 << self.inc[h]);
    }

    #[inline]
    fn has_any_ref(&self) -> bool {
        self.refs[..self.num_hosts as usize].iter().any(|&r| r != 0)
    }

    #[inline]
    fn has_accepted(&self, h: usize, id: u8) -> bool {
        (self.accepted[h] & (1u8 << (id - 1))) != 0
    }

    #[inline]
    fn add_accepted(&mut self, h: usize, id: u8) {
        self.accepted[h] |= 1u8 << (id - 1);
    }

    #[inline]
    fn remove_accepted(&mut self, h: usize, id: u8) {
        self.accepted[h] &= !(1u8 << (id - 1));
    }

    #[inline]
    fn add_prep(&mut self, from: usize, to: usize, id: u8) {
        self.prep_msgs[from][to] |= 1u8 << (id - 1);
    }

    #[inline]
    fn add_prepared(&mut self, id: u8, k: u8, tok: u8) {
        self.prepared_msgs |= prepared_bit(id, k, tok);
    }

    #[inline]
    fn add_abort(&mut self, to: usize, id: u8) {
        self.abort_msgs[to] |= 1u8 << (id - 1);
    }

    #[inline]
    fn add_req(&mut self, to: usize, id: u8, n: u8, k: u8, tok: u8) {
        self.req_msgs[to] |= req_bit(id, n, k, tok);
    }

    #[inline]
    fn req_nt_bits(&self, to: usize, id: u8, k: u8) -> u64 {
        let mask = (1u64 << (LOG_SLOTS * TOK_SLOTS)) - 1;
        (self.req_msgs[to] >> req_nt_shift(id, k)) & mask
    }

    #[inline]
    fn add_ans(&mut self, id: u8, yes: bool) {
        self.ans_msgs |= ans_bit(id, yes);
    }

    #[inline]
    fn has_ans(&self, id: u8, yes: bool) -> bool {
        (self.ans_msgs & ans_bit(id, yes)) != 0
    }

    #[inline]
    fn add_release(&mut self, to: usize, id: u8) {
        self.release_msgs[to] |= 1u8 << (id - 1);
    }

    #[inline]
    fn gives_up(&mut self, t: usize) {
        self.st[t] = CellState::None;
        self.mig[t] = 0;
        self.partner[t] = NO_HOST;
        self.tok[t] = 0;
        self.remove_ref(t);
    }

    /// Implements `VIEW View`: discards `prepared` and `ans` messages that fail
    /// `Live(a)`. Because migration IDs are monotonically allocated and never
    /// reused after a source leaves `writer`/`handing`, non-live `prepared` and
    /// `ans` messages can never become live or enable any action again.
    #[inline]
    fn prune_dead_msgs(&mut self) {
        let n = self.num_hosts as usize;
        if self.prepared_msgs != 0 {
            let width = INC_SLOTS * TOK_SLOTS;
            let slot_mask = (1u32 << width) - 1;
            let mut keep = 0u32;
            for h in 0..n {
                if self.st[h] == CellState::Writer && self.mig[h] != 0 {
                    keep |= slot_mask << ((self.mig[h] - 1) as usize * width);
                }
            }
            self.prepared_msgs &= keep;
        }
        if self.ans_msgs != 0 {
            let mut keep = 0u8;
            for h in 0..n {
                if self.st[h] == CellState::Handing && self.mig[h] != 0 {
                    keep |= 0b11u8 << ((self.mig[h] - 1) as usize * 2);
                }
            }
            self.ans_msgs &= keep;
        }
    }

    /// Applies host bijection `h -> perm[h]` to every host-indexed field and
    /// host-valued reference in the state (`SYMMETRY HostPerms`).
    #[inline]
    fn permute(&self, perm: [u8; MAX_HOSTS]) -> Self {
        let mut out = *self;
        for h in 0..MAX_HOSTS {
            let nh = perm[h] as usize;
            out.st[nh] = self.st[h];
            out.phase[nh] = self.phase[h];
            out.mig[nh] = self.mig[h];
            out.partner[nh] =
                if self.partner[h] == NO_HOST { NO_HOST } else { perm[self.partner[h] as usize] };
            out.log[nh] = self.log[h];
            out.refs[nh] = self.refs[h];
            out.inc[nh] = self.inc[h];
            out.tok[nh] = self.tok[h];
            out.accepted[nh] = self.accepted[h];
            out.rlist[nh] = self.rlist[h];
            out.abort_msgs[nh] = self.abort_msgs[h];
            out.release_msgs[nh] = self.release_msgs[h];
            out.took[nh] = self.took[h];
            out.req_msgs[nh] = self.req_msgs[h];
            for t in 0..MAX_HOSTS {
                let nt = perm[t] as usize;
                out.prep_msgs[nh][nt] = self.prep_msgs[h][t];
            }
        }
        out
    }

    #[inline]
    fn pursued(&self, t: usize) -> bool {
        let s = self.partner[t];
        s != NO_HOST
            && matches!(self.st[s as usize], CellState::Writer | CellState::Handing)
            && self.mig[s as usize] == self.mig[t]
    }

    /// `NothingNeededGone` invariant from `Ephemeral.tla`.
    pub fn nothing_needed_gone(&self) -> bool {
        if self.data {
            return true;
        }
        (0..self.num_hosts as usize).all(|h| {
            !matches!(self.st[h], CellState::Writer | CellState::Handing)
                && !(self.st[h] == CellState::Receiving && self.pursued(h))
        })
    }

    /// `OneWriter` invariant from `Ephemeral.tla`.
    pub fn one_writer(&self, model: &EphemeralModel) -> bool {
        (0..self.num_hosts as usize).filter(|&h| model.serving(self, h)).count() <= 1
    }

    /// `HandOverLosesNothing` invariant from `Ephemeral.tla`.
    pub fn hand_over_loses_nothing(&self) -> bool {
        (0..self.num_hosts as usize)
            .all(|h| self.st[h] != CellState::Writer || self.log[h] >= self.told)
    }

    /// `MigratesAgain` invariant from `Ephemeral.tla`.
    pub fn migrates_again(&self, model: &EphemeralModel) -> bool {
        if self.migrations >= model.max_migrations {
            return true;
        }
        let next_id = self.migrations + 1;
        let n = self.num_hosts as usize;
        for s in 0..n {
            if self.st[s] == CellState::Writer && self.mig[s] == 0 {
                for t in 0..n {
                    if s != t
                        && matches!(self.st[t], CellState::None | CellState::Receiving)
                        && !model.takes(self, t, next_id)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }
}

impl Representative for State {
    fn representative(&self) -> Self {
        let mut base = *self;
        base.prune_dead_msgs();
        match base.num_hosts {
            2 => {
                let cand = base.permute([1, 0, 2]);
                if cand < base { cand } else { base }
            }
            3 => {
                const PERMS: [[u8; MAX_HOSTS]; 5] =
                    [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
                let mut best = base;
                for perm in PERMS {
                    let cand = base.permute(perm);
                    if cand < best {
                        best = cand;
                    }
                }
                best
            }
            _ => base,
        }
    }
}

impl Model for EphemeralModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        assert!((1..=MAX_HOSTS).contains(&self.num_hosts), "num_hosts must be in 1..={MAX_HOSTS}");
        assert!(
            self.max_migrations as usize <= MAX_MIGRATIONS,
            "max_migrations must be <= {MAX_MIGRATIONS}"
        );
        assert!(self.max_commits <= MAX_COMMITS, "max_commits must be <= {MAX_COMMITS}");
        assert!(self.max_losses <= MAX_LOSSES, "max_losses must be <= {MAX_LOSSES}");

        vec![State {
            st: [CellState::None; MAX_HOSTS],
            phase: [Phase::Serving; MAX_HOSTS],
            mig: [0; MAX_HOSTS],
            partner: [NO_HOST; MAX_HOSTS],
            log: [0; MAX_HOSTS],
            refs: [0; MAX_HOSTS],
            inc: [0; MAX_HOSTS],
            tok: [0; MAX_HOSTS],
            accepted: [0; MAX_HOSTS],
            rlist: [0; MAX_HOSTS],
            abort_msgs: [0; MAX_HOSTS],
            release_msgs: [0; MAX_HOSTS],
            took: [[0; MAX_MIGRATIONS]; MAX_HOSTS],
            prep_msgs: [[0; MAX_HOSTS]; MAX_HOSTS],
            req_msgs: [0; MAX_HOSTS],
            prepared_msgs: 0,
            ans_msgs: 0,
            named: true,
            data: true,
            told: 0,
            forked: false,
            gphase: GPhase::Idle,
            gnamed: true,
            grefs: false,
            passes: 0,
            crashes: 0,
            losses: 0,
            migrations: 0,
            handovers: 0,
            retired: 0,
            num_hosts: self.num_hosts as u8,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        let n = self.num_hosts;

        // ---- The version and the collector ----
        if s.named {
            actions.push(Action::Drop);
        }
        match s.gphase {
            GPhase::Idle => {
                if s.passes < self.max_passes && s.data {
                    actions.push(Action::GcRead);
                }
            }
            GPhase::Read => actions.push(Action::GcList),
            GPhase::Listed => actions.push(Action::GcDelete),
        }

        // ---- Per-host cell and host actions ----
        for h in 0..n {
            let h_u8 = h as u8;

            if s.phase[h] == Phase::Serving {
                // ForkBegin
                if !s.forked && (self.rules.forks_refer_first || s.named) {
                    actions.push(Action::ForkBegin(h_u8));
                }

                // State-specific serving actions
                match s.st[h] {
                    CellState::Forking => actions.push(Action::ForkRead(h_u8)),
                    CellState::Early => actions.push(Action::ForkLate(h_u8)),
                    CellState::Failing => actions.push(Action::ForkFail(h_u8)),
                    CellState::Writer => {
                        if s.mig[h] == 0 {
                            if s.migrations < self.max_migrations {
                                for t in 0..n {
                                    if t != h {
                                        actions
                                            .push(Action::SourcePrepares { s: h_u8, t: t as u8 });
                                    }
                                }
                            }
                        } else {
                            actions.push(Action::SourceLoses(h_u8));
                            let id = s.mig[h];
                            let width = INC_SLOTS * TOK_SLOTS;
                            let base = (id - 1) as usize * width;
                            let kt_bits = (s.prepared_msgs >> base) & ((1u32 << width) - 1);
                            if kt_bits != 0 {
                                for k in 0..=self.max_losses {
                                    for tok in 1..=2u8 {
                                        let bit =
                                            1u32 << (k as usize * TOK_SLOTS + (tok - 1) as usize);
                                        if (kt_bits & bit) != 0 {
                                            actions.push(Action::Hand { s: h_u8, k, tok });
                                        }
                                    }
                                }
                            }
                        }
                    }
                    CellState::Handing => {
                        if self.aborts_handing {
                            actions.push(Action::SourceAbortsHanding(h_u8));
                        }
                        let id = s.mig[h];
                        if s.has_ans(id, false) {
                            actions.push(Action::SourceHears { s: h_u8, yes: false });
                        }
                        if s.has_ans(id, true) {
                            actions.push(Action::SourceHears { s: h_u8, yes: true });
                        }
                    }
                    CellState::Receiving => {
                        actions.push(Action::TargetAbort(h_u8));
                        let src = s.partner[h];
                        if src != NO_HOST {
                            let src_idx = src as usize;
                            if s.phase[src_idx] == Phase::Serving
                                && matches!(s.st[src_idx], CellState::Writer | CellState::Handing)
                                && s.mig[src_idx] == s.mig[h]
                                && s.log[h] != s.log[src_idx]
                            {
                                actions.push(Action::Round(h_u8));
                            }
                        }
                    }
                    CellState::GaveUp => actions.push(Action::SourceGone(h_u8)),
                    CellState::None => {}
                }

                // Commit
                if self.serving(s, h) && s.log[h] < self.max_commits {
                    actions.push(Action::Commit(h_u8));
                }

                // TargetPrepares (m.kind = "prep", m.to = h)
                for from in 0..n {
                    let mut mask = s.prep_msgs[from][h];
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as u8;
                        mask &= mask - 1;
                        let id = bit + 1;
                        let next_tok = s.took[h][bit as usize] + 1;
                        if !s.has_accepted(h, id) && self.takes(s, h, id) && next_tok <= 2 {
                            actions.push(Action::TargetPrepares { from: from as u8, to: h_u8, id });
                        }
                    }
                }

                // TargetHearsAbort (m.kind = "abort", m.to = h)
                if s.st[h] == CellState::Receiving && s.mig[h] != 0 {
                    let id = s.mig[h];
                    if (s.abort_msgs[h] & (1u8 << (id - 1))) != 0 {
                        actions.push(Action::TargetHearsAbort { to: h_u8, id });
                    }
                }

                // TargetHearsRelease (m.kind = "release", m.to = h)
                let mut rel = s.release_msgs[h] & s.accepted[h];
                while rel != 0 {
                    let bit = rel.trailing_zeros() as u8;
                    rel &= rel - 1;
                    actions.push(Action::TargetHearsRelease { to: h_u8, id: bit + 1 });
                }

                // TargetAnswer (m.kind = "req", m.to = h, m.k = inc[h])
                if s.req_msgs[h] != 0 {
                    let k = s.inc[h];
                    for id in 1..=s.migrations {
                        let nt_bits = s.req_nt_bits(h, id, k);
                        if nt_bits == 0 {
                            continue;
                        }
                        let remembered = self.remembers(s, h, id);
                        let taking = s.st[h] == CellState::Receiving && s.mig[h] == id;
                        if remembered {
                            actions.push(Action::TargetAnswerRemembered { to: h_u8, id });
                        }
                        if taking {
                            if has_matching_req(
                                nt_bits,
                                s.log[h],
                                s.tok[h],
                                self.rules.open_at_named,
                                self.rules.bound_to_prepare,
                            ) {
                                actions.push(Action::TargetAnswerAccept { to: h_u8, id });
                            }
                            actions.push(Action::TargetAnswerRefuse { to: h_u8, id });
                        }
                        if !remembered && !taking {
                            actions.push(Action::TargetAnswerNo { to: h_u8, id });
                        }
                    }
                }
            }

            // Host lifecycle: Crash, Start, Retire, Lose, Decommission
            if s.phase[h] != Phase::Down && s.crashes < self.max_crashes {
                actions.push(Action::Crash(h_u8));
            }
            if s.phase[h] == Phase::Down {
                actions.push(Action::Start(h_u8));
            }
            if s.phase[h] == Phase::Starting {
                actions.push(Action::Retire(h_u8));
            }
            if s.losses < self.max_losses {
                actions.push(Action::Lose(h_u8));
            }
            for k in 0..s.inc[h] {
                if (s.refs[h] & (1u8 << k)) != 0 {
                    actions.push(Action::Decommission { h: h_u8, k });
                }
            }
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::Drop => {
                s.named = false;
            }
            Action::GcRead => {
                s.gphase = GPhase::Read;
                s.gnamed = last.named;
                s.passes += 1;
            }
            Action::GcList => {
                s.gphase = GPhase::Listed;
                s.grefs = last.has_any_ref();
            }
            Action::GcDelete => {
                s.data = last.data && (last.gnamed || last.grefs);
                s.gphase = GPhase::Idle;
            }
            Action::ForkBegin(h) => {
                let h = h as usize;
                s.forked = true;
                if self.rules.forks_refer_first {
                    s.add_ref(h);
                    s.st[h] = CellState::Forking;
                } else {
                    s.st[h] = CellState::Early;
                }
            }
            Action::ForkRead(h) => {
                let h = h as usize;
                s.st[h] = if last.named { CellState::Writer } else { CellState::Failing };
            }
            Action::ForkLate(h) => {
                let h = h as usize;
                s.add_ref(h);
                s.st[h] = CellState::Writer;
            }
            Action::ForkFail(h) => {
                let h = h as usize;
                s.remove_ref(h);
                s.st[h] = CellState::None;
            }
            Action::Commit(h) => {
                let h = h as usize;
                let next_log = last.log[h] + 1;
                s.log[h] = next_log;
                s.told = last.told.max(next_log);
            }
            Action::SourcePrepares { s: src, t } => {
                let src = src as usize;
                let id = last.migrations + 1;
                s.migrations = id;
                s.mig[src] = id;
                s.partner[src] = t;
                s.add_prep(src, t as usize, id);
            }
            Action::TargetPrepares { from, to, id } => {
                let to = to as usize;
                let next_tok = last.took[to][(id - 1) as usize] + 1;
                s.took[to][(id - 1) as usize] = next_tok;
                s.st[to] = CellState::Receiving;
                s.log[to] = 0;
                s.mig[to] = id;
                s.partner[to] = from;
                s.tok[to] = next_tok;
                if self.rules.target_refers_first {
                    s.add_ref(to);
                }
                s.add_prepared(id, last.inc[to], next_tok);
            }
            Action::Round(t) => {
                let t = t as usize;
                let src = last.partner[t] as usize;
                s.log[t] = last.log[src];
            }
            Action::TargetAbort(t) => {
                s.gives_up(t as usize);
            }
            Action::SourceLoses(src) => {
                let src = src as usize;
                s.add_abort(last.partner[src] as usize, last.mig[src]);
                s.mig[src] = 0;
                s.partner[src] = NO_HOST;
            }
            Action::SourceAbortsHanding(src) => {
                let src = src as usize;
                s.add_abort(last.partner[src] as usize, last.mig[src]);
                if !self.rules.abort_asks_target {
                    s.st[src] = CellState::Writer;
                    s.mig[src] = 0;
                    s.partner[src] = NO_HOST;
                }
            }
            Action::TargetHearsAbort { to, .. } => {
                s.gives_up(to as usize);
            }
            Action::Hand { s: src, k, tok } => {
                let src = src as usize;
                s.add_req(last.partner[src] as usize, last.mig[src], last.log[src], k, tok);
                s.st[src] = CellState::Handing;
                if !self.rules.source_retires_last {
                    s.remove_ref(src);
                }
            }
            Action::TargetAnswerRemembered { id, .. } => {
                s.add_ans(id, true);
            }
            Action::TargetAnswerAccept { to, id } => {
                let to = to as usize;
                s.st[to] = CellState::Writer;
                s.mig[to] = 0;
                s.partner[to] = NO_HOST;
                s.tok[to] = 0;
                s.add_accepted(to, id);
                if !self.rules.target_refers_first {
                    s.add_ref(to);
                }
                s.add_ans(id, true);
                s.handovers += 1;
            }
            Action::TargetAnswerRefuse { to, id } => {
                if self.rules.refuse_final {
                    s.gives_up(to as usize);
                }
                s.add_ans(id, false);
            }
            Action::TargetAnswerNo { id, .. } => {
                s.add_ans(id, false);
            }
            Action::SourceHears { s: src, yes } => {
                let src = src as usize;
                if yes {
                    s.st[src] = CellState::GaveUp;
                } else {
                    s.st[src] = CellState::Writer;
                    s.mig[src] = 0;
                    s.partner[src] = NO_HOST;
                }
            }
            Action::SourceGone(src) => {
                let src = src as usize;
                s.st[src] = CellState::None;
                s.log[src] = 0;
                s.remove_ref(src);
                s.add_release(last.partner[src] as usize, last.mig[src]);
                s.mig[src] = 0;
                s.partner[src] = NO_HOST;
            }
            Action::TargetHearsRelease { to, id } => {
                s.remove_accepted(to as usize, id);
            }
            Action::Crash(h) => {
                let h = h as usize;
                let old_st = last.st[h];
                s.crashes += 1;
                s.phase[h] = Phase::Down;
                if is_volatile(old_st) {
                    s.st[h] = CellState::None;
                    s.log[h] = 0;
                }
                if !is_kept(old_st) {
                    s.mig[h] = 0;
                    s.partner[h] = NO_HOST;
                }
                s.tok[h] = 0;
            }
            Action::Start(h) => {
                let h = h as usize;
                s.phase[h] = Phase::Starting;
                s.rlist[h] = last.refs[h] & (1u8 << last.inc[h]);
            }
            Action::Retire(h) => {
                let h = h as usize;
                let gone = if !self.rules.retire_only_unheld || !is_held(last.st[h]) {
                    last.rlist[h]
                } else {
                    0
                };
                let removed = gone & last.refs[h];
                s.refs[h] &= !gone;
                s.retired += removed.count_ones() as u8;
                s.phase[h] = Phase::Serving;
                s.rlist[h] = 0;
            }
            Action::Lose(h) => {
                let h = h as usize;
                s.losses += 1;
                s.inc[h] += 1;
                s.phase[h] = Phase::Down;
                s.rlist[h] = 0;
                s.st[h] = CellState::None;
                s.log[h] = 0;
                s.mig[h] = 0;
                s.partner[h] = NO_HOST;
                s.tok[h] = 0;
                s.accepted[h] = 0;
            }
            Action::Decommission { h, k } => {
                s.refs[h as usize] &= !(1u8 << k);
            }
        }
        s.prune_dead_msgs();
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("NothingNeededGone", |_, s: &State| s.nothing_needed_gone()),
            Property::always("OneWriter", |m: &Self, s: &State| s.one_writer(m)),
            Property::always("HandOverLosesNothing", |_, s: &State| s.hand_over_loses_nothing()),
            Property::always("MigratesAgain", |m: &Self, s: &State| s.migrates_again(m)),
        ]
    }
}

/// Runs both full intact models (`Ephemeral` and `EphemeralThree`), all 11
/// `No*` rule-removal mutations, and all 5 `Reaches*` reachability witnesses.
pub fn run_all(threads: usize) {
    let (u_default, _) = check_intact_sym(EphemeralModel::DEFAULT, threads);
    assert_eq!(u_default, 156_577_650);
    let (u_three, _) = check_intact_sym(EphemeralModel::THREE, threads);
    assert_eq!(u_three, 116_091_514);

    // All 11 rule-removal mutations (`No*`).
    check_mutation(
        "ephemeral/NoAbortAsksTarget",
        EphemeralModel {
            aborts_handing: true,
            rules: Rules { abort_asks_target: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "OneWriter",
        |m, s| s.one_writer(m),
        threads,
    );
    check_mutation(
        "ephemeral/NoBoundToPrepare",
        EphemeralModel {
            rules: Rules { bound_to_prepare: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "OneWriter",
        |m, s| s.one_writer(m),
        threads,
    );
    check_mutation(
        "ephemeral/NoForksReferFirst",
        EphemeralModel {
            rules: Rules { forks_refer_first: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "NothingNeededGone",
        |_, s| s.nothing_needed_gone(),
        threads,
    );
    check_mutation(
        "ephemeral/NoOpenAtNamed",
        EphemeralModel {
            rules: Rules { open_at_named: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "HandOverLosesNothing",
        |_, s| s.hand_over_loses_nothing(),
        threads,
    );
    check_mutation(
        "ephemeral/NoRefuseFinal",
        EphemeralModel {
            rules: Rules { refuse_final: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "OneWriter",
        |m, s| s.one_writer(m),
        threads,
    );
    check_mutation(
        "ephemeral/NoRemembersAccepted",
        EphemeralModel {
            rules: Rules { remembers_accepted: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_THREE
        },
        "OneWriter",
        |m, s| s.one_writer(m),
        threads,
    );
    check_mutation(
        "ephemeral/NoRetireOnlyUnheld",
        EphemeralModel {
            rules: Rules { retire_only_unheld: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "NothingNeededGone",
        |_, s| s.nothing_needed_gone(),
        threads,
    );
    check_mutation(
        "ephemeral/NoSourceGivesUpFirst",
        EphemeralModel {
            rules: Rules { source_gives_up_first: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "HandOverLosesNothing",
        |_, s| s.hand_over_loses_nothing(),
        threads,
    );
    check_mutation(
        "ephemeral/NoSourceRetiresLast",
        EphemeralModel {
            rules: Rules { source_retires_last: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "NothingNeededGone",
        |_, s| s.nothing_needed_gone(),
        threads,
    );
    check_mutation(
        "ephemeral/NoSupersedes",
        EphemeralModel {
            rules: Rules { supersedes: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "MigratesAgain",
        |m, s| s.migrates_again(m),
        threads,
    );
    check_mutation(
        "ephemeral/NoTargetRefersFirst",
        EphemeralModel {
            rules: Rules { target_refers_first: false, ..Rules::ALL },
            ..EphemeralModel::MUTATION_TWO
        },
        "NothingNeededGone",
        |_, s| s.nothing_needed_gone(),
        threads,
    );

    // All 5 reachability witnesses (`specs/ephemeral/mutations/Reaches*.cfg`).
    check_reaches(
        "ephemeral/ReachesCollected",
        EphemeralModel::MUTATION_TWO,
        "ReachesCollected",
        |_, s| !s.data,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesHandOver",
        EphemeralModel::MUTATION_TWO,
        "ReachesHandOver",
        |_, s| s.handovers > 0,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesHandOverBack",
        EphemeralModel::MUTATION_TWO,
        "ReachesHandOverBack",
        |_, s| s.handovers >= 2,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesHandOverThree",
        EphemeralModel::MUTATION_THREE,
        "ReachesHandOverThree",
        |_, s| s.handovers >= 2,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesRetired",
        EphemeralModel::MUTATION_TWO,
        "ReachesRetired",
        |_, s| s.retired > 0,
        threads,
    );
}
