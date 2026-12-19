// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Storage v11 / bucket layout 43 Stateright model for ephemeral cells.
//!
//! Every ephemeral cell has a `<child>head` record carrying `ephemeral_owner: Some(inc)` and ONE
//! permanent `<parent>refs/<at>/<c>` reference written at fork and retired only after `<child>head`
//! is deleted. Live handover uses `layout::Transfer` CAS on `<child>head` (no per-incarnation refs,
//! no local host journal, no `accepted/` table, no `list_origin_single_page`).

use stateright::{Model, Property, Representative};

use crate::check::{check_intact_sym, check_mutation, check_reaches};

pub const MAX_HOSTS: usize = 3;
pub const NO_HOST: u8 = u8::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub forks_refer_first: bool,
    pub source_gives_up_first: bool,
    pub open_at_named: bool,
    pub cas_commit: bool,
    pub abandon_checks_both_pending: bool,
    pub abandon_conditional_cas: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        forks_refer_first: true,
        source_gives_up_first: true,
        open_at_named: true,
        cas_commit: true,
        abandon_checks_both_pending: true,
        abandon_conditional_cas: true,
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
    pub rules: Rules,
}

impl EphemeralModel {
    pub const DEFAULT: Self = Self {
        num_hosts: 2,
        max_commits: 2,
        max_migrations: 2,
        max_crashes: 1,
        max_losses: 1,
        max_passes: 2,
        rules: Rules::ALL,
    };

    pub const THREE: Self = Self {
        num_hosts: 3,
        max_commits: 1,
        max_migrations: 2,
        max_crashes: 1,
        max_losses: 1,
        max_passes: 2,
        rules: Rules::ALL,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Inc {
    pub host: u8,
    pub num: u8,
}

impl Inc {
    pub const NONE: Self = Self { host: NO_HOST, num: 0 };

    fn remap(self, p: &[u8; MAX_HOSTS]) -> Self {
        if self.host == NO_HOST {
            self
        } else {
            Self { host: p[self.host as usize], num: self.num }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Phase {
    Serving,
    Down,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum HostState {
    None,
    Forking,
    Early,
    Failing,
    Writer,
    Handing,
    Staged,
    Committed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum HeadState {
    None,
    Forking,
    Live,
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum XferState {
    None,
    Pending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum GPhase {
    Idle,
    Read,
    Listed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum APhase {
    Idle,
    Read,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct State {
    pub num_hosts: u8,
    pub named: bool,
    pub data: bool,
    pub cref: bool,
    pub head: HeadState,
    pub owner: Inc,
    pub xfer: XferState,
    pub xfer_target: Inc,
    pub xfer_log: u8,
    pub head_ver: u8,
    /// Bitmask per host of decommissioned incarnation generations `k` (`(decomm[h] & (1 << k)) != 0`).
    pub decomm: [u8; MAX_HOSTS],
    pub inc: [u8; MAX_HOSTS],
    pub phase: [Phase; MAX_HOSTS],
    pub st: [HostState; MAX_HOSTS],
    pub staged_ver: [u8; MAX_HOSTS],
    pub log: [u8; MAX_HOSTS],
    pub told: u8,
    pub forked: bool,
    pub gphase: GPhase,
    pub gnamed: bool,
    pub grefs: bool,
    pub aphase: APhase,
    pub aver: u8,
    pub aowner: Inc,
    pub atarget: Inc,
    pub axfer: XferState,
    pub passes: u8,
    pub crashes: u8,
    pub losses: u8,
    pub migrations: u8,
    pub handovers: u8,
    pub aborts: u8,
    pub boot_recovered: u8,
    pub abandoned: u8,
    pub both_dead_abandoned: u8,
}

impl State {
    fn cur_inc(&self, h: usize) -> Inc {
        Inc { host: h as u8, num: self.inc[h] }
    }

    fn is_decomm(&self, i: Inc) -> bool {
        i.host != NO_HOST && (self.decomm[i.host as usize] & (1u8 << i.num)) != 0
    }

    fn serving(&self, h: usize, rules: &Rules) -> bool {
        self.st[h] == HostState::Writer
            || (self.st[h] == HostState::Handing && !rules.source_gives_up_first)
    }

    pub fn nothing_needed_gone(&self) -> bool {
        for h in 0..self.num_hosts as usize {
            let live_owner = matches!(self.st[h], HostState::Writer | HostState::Committed)
                || (self.st[h] == HostState::Handing && self.owner == self.cur_inc(h));
            if !self.is_decomm(self.cur_inc(h)) && live_owner && !self.data {
                return false;
            }
        }
        true
    }

    pub fn one_writer(&self, rules: &Rules) -> bool {
        let mut count = 0usize;
        for h in 0..self.num_hosts as usize {
            if self.serving(h, rules) {
                count += 1;
            }
        }
        count <= 1
    }

    pub fn hand_over_loses_nothing(&self) -> bool {
        for h in 0..self.num_hosts as usize {
            if matches!(self.st[h], HostState::Writer | HostState::Committed)
                && self.log[h] < self.told
            {
                return false;
            }
        }
        true
    }

    pub fn live_cell_not_abandoned(&self) -> bool {
        for h in 0..self.num_hosts as usize {
            let me = self.cur_inc(h);
            if self.is_decomm(me) {
                continue;
            }
            let live = matches!(self.st[h], HostState::Writer | HostState::Committed)
                || (self.st[h] == HostState::Handing && self.owner == me)
                || (self.st[h] == HostState::Staged
                    && self.log[h] >= self.told
                    && self.xfer_target == me);
            if live && self.head == HeadState::Deleted {
                return false;
            }
        }
        true
    }

    fn permute(&self, p: &[u8; MAX_HOSTS]) -> Self {
        let mut out = *self;
        out.owner = self.owner.remap(p);
        out.xfer_target = self.xfer_target.remap(p);
        out.aowner = self.aowner.remap(p);
        out.atarget = self.atarget.remap(p);
        for h in 0..self.num_hosts as usize {
            let nh = p[h] as usize;
            out.decomm[nh] = self.decomm[h];
            out.inc[nh] = self.inc[h];
            out.phase[nh] = self.phase[h];
            out.st[nh] = self.st[h];
            out.staged_ver[nh] = self.staged_ver[h];
            out.log[nh] = self.log[h];
        }
        out
    }
}

impl Representative for State {
    fn representative(&self) -> Self {
        const PERMS_2: [[u8; MAX_HOSTS]; 2] = [[0, 1, 2], [1, 0, 2]];
        const PERMS_3: [[u8; MAX_HOSTS]; 6] =
            [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        let perms: &[[u8; MAX_HOSTS]] = if self.num_hosts <= 2 { &PERMS_2 } else { &PERMS_3 };
        let mut best = *self;
        for p in &perms[1..] {
            let cand = self.permute(p);
            if cand < best {
                best = cand;
            }
        }
        best
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    Drop,
    GcRead,
    GcList,
    GcDelete,
    AbandonRead,
    AbandonCommit,
    AbandonDismiss,
    GcRetireRef,
    ForkBegin(u8),
    ForkRead(u8),
    ForkLate(u8),
    ForkFail(u8),
    Commit(u8),
    TransferPrepare(u8, u8),
    TargetStage(u8, u8),
    TargetAccept(u8),
    TargetInstall(u8),
    TargetDropStaged(u8),
    SourceClean(u8),
    SourceAbort(u8),
    Crash(u8),
    Start(u8),
    Lose(u8),
    Decommission(u8, u8),
}

impl Model for EphemeralModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State {
            num_hosts: self.num_hosts as u8,
            named: true,
            data: true,
            cref: false,
            head: HeadState::None,
            owner: Inc::NONE,
            xfer: XferState::None,
            xfer_target: Inc::NONE,
            xfer_log: 0,
            head_ver: 0,
            decomm: [0; MAX_HOSTS],
            inc: [0; MAX_HOSTS],
            phase: [Phase::Serving; MAX_HOSTS],
            st: [HostState::None; MAX_HOSTS],
            staged_ver: [0; MAX_HOSTS],
            log: [0; MAX_HOSTS],
            told: 0,
            forked: false,
            gphase: GPhase::Idle,
            gnamed: true,
            grefs: false,
            aphase: APhase::Idle,
            aver: 0,
            aowner: Inc::NONE,
            atarget: Inc::NONE,
            axfer: XferState::None,
            passes: 0,
            crashes: 0,
            losses: 0,
            migrations: 0,
            handovers: 0,
            aborts: 0,
            boot_recovered: 0,
            abandoned: 0,
            both_dead_abandoned: 0,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.named {
            actions.push(Action::Drop);
        }
        if s.gphase == GPhase::Idle && s.passes < self.max_passes && s.data {
            actions.push(Action::GcRead);
        }
        if s.gphase == GPhase::Read {
            actions.push(Action::GcList);
        }
        if s.gphase == GPhase::Listed {
            actions.push(Action::GcDelete);
        }
        if s.aphase == APhase::Idle && s.passes < self.max_passes && s.head == HeadState::Live {
            actions.push(Action::AbandonRead);
        }
        if s.aphase == APhase::Read {
            if s.is_decomm(s.aowner)
                && (!(s.axfer == XferState::Pending && self.rules.abandon_checks_both_pending)
                    || s.is_decomm(s.atarget))
            {
                actions.push(Action::AbandonCommit);
            }
            actions.push(Action::AbandonDismiss);
        }
        if s.head == HeadState::Deleted && s.cref {
            actions.push(Action::GcRetireRef);
        }
        for h in 0..self.num_hosts {
            let me = s.cur_inc(h);
            if s.phase[h] == Phase::Serving {
                if !s.forked && !s.is_decomm(me) && (self.rules.forks_refer_first || s.named) {
                    actions.push(Action::ForkBegin(h as u8));
                }
                if s.st[h] == HostState::Forking && s.head == HeadState::Forking && s.owner == me {
                    actions.push(Action::ForkRead(h as u8));
                }
                if s.st[h] == HostState::Early {
                    actions.push(Action::ForkLate(h as u8));
                }
                if s.st[h] == HostState::Failing {
                    actions.push(Action::ForkFail(h as u8));
                }
                if s.serving(h, &self.rules) && s.log[h] < self.max_commits {
                    actions.push(Action::Commit(h as u8));
                }
                if s.st[h] == HostState::Writer
                    && s.head == HeadState::Live
                    && s.owner == me
                    && s.xfer == XferState::None
                    && s.migrations < self.max_migrations
                {
                    for t in 0..self.num_hosts {
                        if t != h {
                            actions.push(Action::TransferPrepare(h as u8, t as u8));
                        }
                    }
                }
                if s.st[h] == HostState::None
                    && s.head == HeadState::Live
                    && s.xfer == XferState::Pending
                    && s.xfer_target == me
                {
                    if self.rules.open_at_named {
                        actions.push(Action::TargetStage(h as u8, s.xfer_log));
                    } else {
                        for l in 0..=s.xfer_log {
                            actions.push(Action::TargetStage(h as u8, l));
                        }
                    }
                }
                if s.st[h] == HostState::Staged {
                    let can_accept = !self.rules.cas_commit
                        || (s.head == HeadState::Live
                            && s.xfer == XferState::Pending
                            && s.xfer_target == me
                            && s.staged_ver[h] == s.head_ver);
                    if can_accept {
                        actions.push(Action::TargetAccept(h as u8));
                    }
                    if !(s.head == HeadState::Live
                        && s.xfer == XferState::Pending
                        && s.xfer_target == me
                        && s.staged_ver[h] == s.head_ver)
                    {
                        actions.push(Action::TargetDropStaged(h as u8));
                    }
                }
                if s.st[h] == HostState::Committed {
                    actions.push(Action::TargetInstall(h as u8));
                }
                if s.st[h] == HostState::Handing
                    && s.head == HeadState::Live
                    && s.owner != me
                    && s.xfer == XferState::None
                {
                    actions.push(Action::SourceClean(h as u8));
                }
                if s.st[h] == HostState::Handing
                    && s.head == HeadState::Live
                    && s.owner == me
                    && s.xfer == XferState::Pending
                {
                    actions.push(Action::SourceAbort(h as u8));
                }
                if s.crashes < self.max_crashes {
                    actions.push(Action::Crash(h as u8));
                }
            } else if !s.is_decomm(me) {
                actions.push(Action::Start(h as u8));
            }
            if s.losses < self.max_losses {
                actions.push(Action::Lose(h as u8));
            }
            for k in 0..s.inc[h] {
                if !s.is_decomm(Inc { host: h as u8, num: k }) {
                    actions.push(Action::Decommission(h as u8, k));
                }
            }
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::Drop => s.named = false,
            Action::GcRead => {
                s.gphase = GPhase::Read;
                s.gnamed = last.named;
                s.passes += 1;
            }
            Action::GcList => {
                s.gphase = GPhase::Listed;
                s.grefs = last.cref;
            }
            Action::GcDelete => {
                s.data = last.data && (last.gnamed || last.grefs);
                s.gphase = GPhase::Idle;
            }
            Action::AbandonRead => {
                s.aphase = APhase::Read;
                s.aver = last.head_ver;
                s.aowner = last.owner;
                s.atarget = last.xfer_target;
                s.axfer = last.xfer;
                s.passes += 1;
            }
            Action::AbandonCommit => {
                s.aphase = APhase::Idle;
                if !(self.rules.abandon_conditional_cas && last.head_ver != last.aver) {
                    s.head = HeadState::Deleted;
                    s.owner = Inc::NONE;
                    s.xfer = XferState::None;
                    s.xfer_log = 0;
                    s.head_ver += 1;
                    s.abandoned += 1;
                    if last.axfer == XferState::Pending {
                        s.both_dead_abandoned += 1;
                    }
                }
            }
            Action::AbandonDismiss => s.aphase = APhase::Idle,
            Action::GcRetireRef => s.cref = false,
            Action::ForkBegin(h) => {
                let h = h as usize;
                s.forked = true;
                if self.rules.forks_refer_first {
                    s.head = HeadState::Forking;
                    s.owner = last.cur_inc(h);
                    s.head_ver += 1;
                    s.cref = true;
                    s.st[h] = HostState::Forking;
                } else {
                    s.st[h] = HostState::Early;
                }
            }
            Action::ForkRead(h) => {
                let h = h as usize;
                if last.named && !last.is_decomm(last.cur_inc(h)) {
                    s.head = HeadState::Live;
                    s.head_ver += 1;
                    s.st[h] = HostState::Writer;
                } else {
                    s.head = HeadState::Deleted;
                    s.owner = Inc::NONE;
                    s.head_ver += 1;
                    s.st[h] = HostState::Failing;
                }
            }
            Action::ForkLate(h) => {
                let h = h as usize;
                s.cref = true;
                s.head = HeadState::Live;
                s.owner = last.cur_inc(h);
                s.head_ver += 1;
                s.st[h] = HostState::Writer;
            }
            Action::ForkFail(h) => {
                let h = h as usize;
                s.cref = false;
                s.st[h] = HostState::None;
            }
            Action::Commit(h) => {
                let h = h as usize;
                s.log[h] += 1;
                s.told = s.told.max(s.log[h]);
            }
            Action::TransferPrepare(src, dst) => {
                let src = src as usize;
                let dst = dst as usize;
                s.migrations += 1;
                s.xfer = XferState::Pending;
                s.xfer_target = last.cur_inc(dst);
                s.xfer_log = last.log[src];
                s.head_ver += 1;
                s.st[src] = HostState::Handing;
            }
            Action::TargetStage(t, l) => {
                let t = t as usize;
                s.log[t] = l;
                s.st[t] = HostState::Staged;
                s.staged_ver[t] = last.head_ver;
            }
            Action::TargetAccept(t) => {
                let t = t as usize;
                if self.rules.cas_commit {
                    s.owner = last.cur_inc(t);
                    s.xfer = XferState::None;
                    s.xfer_target = Inc::NONE;
                    s.xfer_log = 0;
                    s.head_ver += 1;
                }
                s.st[t] = HostState::Committed;
                s.staged_ver[t] = 0;
                s.handovers += 1;
            }
            Action::TargetInstall(t) => s.st[t as usize] = HostState::Writer,
            Action::TargetDropStaged(t) => {
                let t = t as usize;
                s.st[t] = HostState::None;
                s.staged_ver[t] = 0;
                s.log[t] = 0;
            }
            Action::SourceClean(src) => {
                let src = src as usize;
                s.st[src] = HostState::None;
                s.log[src] = 0;
            }
            Action::SourceAbort(src) => {
                let src = src as usize;
                s.xfer = XferState::None;
                s.xfer_target = Inc::NONE;
                s.xfer_log = 0;
                s.head_ver += 1;
                s.st[src] = HostState::Writer;
                s.aborts += 1;
            }
            Action::Crash(h) => {
                s.crashes += 1;
                s.phase[h as usize] = Phase::Down;
            }
            Action::Start(h) => {
                let h = h as usize;
                let me = last.cur_inc(h);
                s.phase[h] = Phase::Serving;
                if last.st[h] == HostState::Committed
                    && last.head == HeadState::Live
                    && last.owner == me
                {
                    s.st[h] = HostState::Writer;
                    s.boot_recovered += 1;
                } else if last.st[h] == HostState::Staged
                    && !(last.head == HeadState::Live && last.owner == me)
                {
                    s.st[h] = HostState::None;
                    s.staged_ver[h] = 0;
                    s.log[h] = 0;
                }
            }
            Action::Lose(h) => {
                let h = h as usize;
                s.losses += 1;
                s.inc[h] += 1;
                s.phase[h] = Phase::Down;
                s.st[h] = HostState::None;
                s.staged_ver[h] = 0;
                s.log[h] = 0;
            }
            Action::Decommission(h, k) => {
                s.decomm[h as usize] |= 1u8 << k;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("NothingNeededGone", |_, s: &State| s.nothing_needed_gone()),
            Property::always("OneWriter", |m: &Self, s: &State| s.one_writer(&m.rules)),
            Property::always("HandOverLosesNothing", |_, s: &State| s.hand_over_loses_nothing()),
            Property::always("LiveCellNotAbandoned", |_, s: &State| s.live_cell_not_abandoned()),
        ]
    }
}

pub fn run_all(threads: usize) {
    let (u2, _) = check_intact_sym(EphemeralModel::DEFAULT, threads);
    assert!(u2 > 0);
    let (u3, _) = check_intact_sym(EphemeralModel::THREE, threads);
    assert!(u3 > 0);

    let mutations: &[(&str, Rules, &'static str, fn(&EphemeralModel, &State) -> bool)] = &[
        (
            "ephemeral/NoForksReferFirst",
            Rules { forks_refer_first: false, ..Rules::ALL },
            "NothingNeededGone",
            |_, s| s.nothing_needed_gone(),
        ),
        (
            "ephemeral/NoSourceGivesUpFirst",
            Rules { source_gives_up_first: false, ..Rules::ALL },
            "OneWriter",
            |m, s| s.one_writer(&m.rules),
        ),
        (
            "ephemeral/NoOpenAtNamed",
            Rules { open_at_named: false, ..Rules::ALL },
            "HandOverLosesNothing",
            |_, s| s.hand_over_loses_nothing(),
        ),
        (
            "ephemeral/NoCasCommit",
            Rules { cas_commit: false, ..Rules::ALL },
            "OneWriter",
            |m, s| s.one_writer(&m.rules),
        ),
        (
            "ephemeral/NoAbandonChecksBothPending",
            Rules { abandon_checks_both_pending: false, ..Rules::ALL },
            "LiveCellNotAbandoned",
            |_, s| s.live_cell_not_abandoned(),
        ),
        (
            "ephemeral/NoAbandonConditionalCas",
            Rules { abandon_conditional_cas: false, ..Rules::ALL },
            "LiveCellNotAbandoned",
            |_, s| s.live_cell_not_abandoned(),
        ),
    ];
    for &(label, rules, prop, pred) in mutations {
        check_mutation(
            label,
            EphemeralModel { rules, ..EphemeralModel::DEFAULT },
            prop,
            pred,
            threads,
        );
    }

    check_reaches(
        "ephemeral/ReachesHandOver",
        EphemeralModel::DEFAULT,
        "HandOver",
        |_, s| s.handovers > 0,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesHandOverBack",
        EphemeralModel::DEFAULT,
        "HandOverBack",
        |_, s| s.handovers >= 2,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesHandOverThree",
        EphemeralModel::THREE,
        "HandOverThree",
        |_, s| s.handovers >= 2,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesAbortResume",
        EphemeralModel::DEFAULT,
        "AbortResume",
        |_, s| s.aborts > 0,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesBootRecovery",
        EphemeralModel::DEFAULT,
        "BootRecovery",
        |_, s| s.boot_recovered > 0,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesCollected",
        EphemeralModel::DEFAULT,
        "Collected",
        |_, s| s.abandoned > 0 && !s.data,
        threads,
    );
    check_reaches(
        "ephemeral/ReachesBothDeadPendingAbandon",
        EphemeralModel { max_losses: 2, ..EphemeralModel::DEFAULT },
        "BothDeadPendingAbandon",
        |_, s| s.both_dead_abandoned > 0,
        threads,
    );
}
