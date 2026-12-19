// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/version-readers/VersionReaders.tla`.

use stateright::{Model, Property};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Rule {
    CheckFork,
    CheckOwner,
    Drain,
    ExactOrigin,
    FreshKey,
    Handoff,
    HoldReservation,
    IdleOnly,
    JoinClosing,
    ObservePut,
    PostCheck,
    ReapLate,
    Reauthorize,
    Relist,
    RetireDead,
    TrackCreate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct VersionReadersModel {
    pub omit: Option<Rule>,
}

impl VersionReadersModel {
    pub const INTACT: Self = Self { omit: None };

    fn on(self, rule: Rule) -> bool {
        self.omit != Some(rule)
    }

    fn key_bit(self, r: usize) -> u8 {
        if self.on(Rule::FreshKey) { 1u8 << r } else { 1u8 }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Name {
    Shared,
    Private,
    Gone,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Gc {
    Idle,
    Keep,
    List,
    Head,
    Held,
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Host {
    Up,
    Offline,
    Dead,
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RunPc {
    New,
    Sent,
    Check,
    Live,
    Draining,
    Making,
    Referred,
    Joined,
    Closing,
    Closed,
    Dead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Joiner {
    None,
    Reserved,
    Reading,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Child {
    None,
    Pending,
    Held,
    Aborted,
    Gone,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Scan {
    Idle,
    Absent,
    Kept,
    Waiting,
    Cleaned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Refused {
    None,
    Private,
    Gone,
    Other,
    Join,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    pub name: Name,
    pub moved: bool,
    pub bytes: bool,
    pub gc: Gc,
    pub swept: bool,
    pub host: Host,
    pub pc: [RunPc; 2],
    pub index: u8,
    pub refs: u8,
    pub pending: u8,
    pub joiner: Joiner,
    pub child: Child,
    pub scan: Scan,
    pub refused: Refused,
    pub bad: bool,
    pub late: bool,
    pub cold: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    ChangeName(Name),
    Move,
    BeginPass,
    FinishSurvey,
    Apply,
    Start(u8),
    Land(u8),
    Admit(u8),
    Cancel(u8),
    Stop(u8),
    Fork(u8),
    ReferChild(u8),
    Handoff(u8),
    Release(u8),
    Reserve,
    CheckJoin,
    Leave,
    AbortChild,
    DropChild,
    LateDelete,
    Partition,
    Crash,
    Retire,
    Reap,
    ColdRead,
    StartScan,
    Inspect,
}

impl State {
    pub fn can_read(&self, r: usize) -> bool {
        (r == 0 && self.joiner == Joiner::Reading)
            || matches!(self.pc[r], RunPc::Live | RunPc::Draining | RunPc::Making | RunPc::Referred)
    }

    pub fn holds(&self, r: usize) -> bool {
        self.can_read(r) || (r == 0 && self.joiner == Joiner::Reserved)
    }

    pub fn needed(&self) -> bool {
        self.holds(0) || self.holds(1) || self.child == Child::Held
    }

    pub fn named(&self) -> bool {
        matches!(self.name, Name::Shared | Name::Private)
    }

    pub fn referenced(&self) -> bool {
        self.refs != 0 || matches!(self.child, Child::Pending | Child::Held)
    }

    fn end_use(&self, model: VersionReadersModel, r: usize) -> RunPc {
        let owns = self.joiner == Joiner::Reading
            || (model.on(Rule::HoldReservation) && self.joiner == Joiner::Reserved);
        if r == 0 && owns { RunPc::Joined } else { RunPc::Closing }
    }

    fn idle(&self, model: VersionReadersModel) -> bool {
        if self.host != Host::Up {
            return false;
        }
        let has_closing_pending =
            (0..2).any(|r| (self.pending & (1u8 << r)) != 0 && self.pc[r] == RunPc::Closing);
        if !has_closing_pending {
            return false;
        }
        !model.on(Rule::IdleOnly)
            || (0..2).all(|r| matches!(self.pc[r], RunPc::New | RunPc::Closed | RunPc::Closing))
    }

    pub fn authorized(&self) -> bool {
        !self.bad
    }

    pub fn protected(&self, model: VersionReadersModel) -> bool {
        (0..2).all(|r| !self.holds(r) || (self.refs & model.key_bit(r)) != 0)
    }

    pub fn cold_bytes(&self) -> bool {
        !self.needed() || self.bytes
    }

    pub fn tracked(&self) -> bool {
        self.host == Host::Retired || (self.refs & !self.index) == 0
    }

    pub fn late_safe(&self, model: VersionReadersModel) -> bool {
        !(self.late && self.pc[1] == RunPc::Live) || (self.refs & model.key_bit(1)) != 0
    }
}

impl Model for VersionReadersModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State {
            name: Name::Shared,
            moved: false,
            bytes: true,
            gc: Gc::Idle,
            swept: false,
            host: Host::Up,
            pc: [RunPc::New; 2],
            index: 0,
            refs: 0,
            pending: 0,
            joiner: Joiner::None,
            child: Child::None,
            scan: Scan::Idle,
            refused: Refused::None,
            bad: false,
            late: false,
            cold: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        match s.name {
            Name::Shared => {
                actions.push(Action::ChangeName(Name::Private));
                actions.push(Action::ChangeName(Name::Gone));
                actions.push(Action::ChangeName(Name::Other));
            }
            Name::Private => {
                actions.push(Action::ChangeName(Name::Gone));
                actions.push(Action::ChangeName(Name::Other));
            }
            Name::Gone | Name::Other => {}
        }
        if !s.moved {
            actions.push(Action::Move);
        }
        if s.gc == Gc::Idle {
            actions.push(Action::BeginPass);
        }
        if matches!(s.gc, Gc::List | Gc::Head) {
            actions.push(Action::FinishSurvey);
        }
        if matches!(s.gc, Gc::Keep | Gc::Held | Gc::Delete) {
            actions.push(Action::Apply);
        }

        for r in 0..2 {
            let r_u8 = r as u8;
            let bit = 1u8 << r;
            if s.host == Host::Up && s.pc[r] == RunPc::New {
                actions.push(Action::Start(r_u8));
            }
            if (s.pending & bit) != 0 {
                actions.push(Action::Land(r_u8));
            }
            if s.host == Host::Up && s.pc[r] == RunPc::Check {
                actions.push(Action::Admit(r_u8));
            }
            if matches!(s.pc[r], RunPc::Sent | RunPc::Check) {
                actions.push(Action::Cancel(r_u8));
            }
            if matches!(s.pc[r], RunPc::Live | RunPc::Draining) {
                actions.push(Action::Stop(r_u8));
            }
            if s.pc[r] == RunPc::Live
                && s.child == Child::None
                && s.pc[0] != RunPc::Making
                && s.pc[1] != RunPc::Making
            {
                actions.push(Action::Fork(r_u8));
            }
            if s.host == Host::Up && s.pc[r] == RunPc::Making {
                actions.push(Action::ReferChild(r_u8));
            }
            if s.host == Host::Up && s.pc[r] == RunPc::Referred {
                actions.push(Action::Handoff(r_u8));
            }
            if s.host == Host::Up
                && (s.pc[r] == RunPc::Closing
                    || (s.pc[r] == RunPc::Draining && !self.on(Rule::Drain))
                    || (s.pc[r] == RunPc::Making && !self.on(Rule::Handoff)))
                && ((s.pending & bit) == 0 || !self.on(Rule::TrackCreate))
            {
                actions.push(Action::Release(r_u8));
            }
        }

        if s.host == Host::Up
            && s.joiner == Joiner::None
            && (s.pc[0] == RunPc::Live
                || (!self.on(Rule::JoinClosing) && s.pc[0] == RunPc::Closing && (s.refs & 1) != 0))
        {
            actions.push(Action::Reserve);
        }
        if s.host == Host::Up && s.joiner == Joiner::Reserved {
            actions.push(Action::CheckJoin);
        }
        if s.joiner != Joiner::None {
            actions.push(Action::Leave);
        }
        if matches!(s.host, Host::Dead | Host::Retired) && s.child == Child::Pending {
            actions.push(Action::AbortChild);
        }
        if s.child == Child::Held {
            actions.push(Action::DropChild);
        }
        if s.pc[0] == RunPc::Closed
            && s.pc[1] == RunPc::Live
            && !s.late
            && (s.refs & self.key_bit(1)) != 0
        {
            actions.push(Action::LateDelete);
        }
        if matches!(s.host, Host::Up | Host::Offline) {
            actions.push(Action::Partition);
            actions.push(Action::Crash);
        }
        if s.host == Host::Dead
            || (s.host == Host::Offline && !self.on(Rule::RetireDead))
            || s.idle(*self)
        {
            actions.push(Action::Retire);
        }
        if s.host == Host::Retired && s.refs != 0 && self.on(Rule::ReapLate) {
            actions.push(Action::Reap);
        }
        if s.host == Host::Up
            && s.name == Name::Gone
            && s.moved
            && s.swept
            && (s.can_read(0) || s.can_read(1))
        {
            actions.push(Action::ColdRead);
        }
        if s.host == Host::Up && s.scan == Scan::Idle && s.pc[0] == RunPc::New {
            actions.push(Action::StartScan);
        }
        if s.host == Host::Up && s.scan == Scan::Absent && (s.index & 1) != 0 {
            actions.push(Action::Inspect);
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::ChangeName(next) => s.name = next,
            Action::Move => s.moved = true,
            Action::BeginPass => {
                s.gc = if self.on(Rule::Relist) {
                    if last.named() || !last.moved { Gc::Keep } else { Gc::List }
                } else if last.referenced() {
                    Gc::Keep
                } else {
                    Gc::Head
                };
            }
            Action::FinishSurvey => {
                let keep = if last.gc == Gc::List {
                    last.referenced()
                } else {
                    last.named() || !last.moved
                };
                s.gc = if keep { Gc::Held } else { Gc::Delete };
            }
            Action::Apply => {
                s.bytes = last.bytes && last.gc != Gc::Delete;
                s.swept = last.swept || last.gc == Gc::Held;
                s.gc = Gc::Idle;
            }
            Action::Start(r) => {
                let r = r as usize;
                s.pc[r] = RunPc::Sent;
                s.index |= self.key_bit(r);
                s.pending |= 1u8 << r;
            }
            Action::Land(r) => {
                let r = r as usize;
                s.pending &= !(1u8 << r);
                s.refs |= self.key_bit(r);
                if last.pc[r] == RunPc::Sent {
                    s.pc[r] = RunPc::Check;
                }
            }
            Action::Admit(r) => {
                let r = r as usize;
                let allowed = last.name == Name::Shared;
                let accept = allowed
                    || (!self.on(Rule::PostCheck) && last.name == Name::Gone)
                    || (!self.on(Rule::ExactOrigin) && last.name == Name::Other);
                s.pc[r] = if accept { RunPc::Live } else { RunPc::Closing };
                s.bad = last.bad || (accept && !allowed);
                if !accept {
                    s.refused = match last.name {
                        Name::Private => Refused::Private,
                        Name::Gone => Refused::Gone,
                        Name::Other => Refused::Other,
                        Name::Shared => unreachable!(),
                    };
                }
            }
            Action::Reserve => s.joiner = Joiner::Reserved,
            Action::CheckJoin => {
                let accept = last.name == Name::Shared
                    || (!self.on(Rule::Reauthorize) && last.name == Name::Private);
                s.joiner = if accept { Joiner::Reading } else { Joiner::None };
                if !accept && last.pc[0] == RunPc::Joined {
                    s.pc[0] = RunPc::Closing;
                }
                s.bad = last.bad || (accept && last.name != Name::Shared);
                if !accept {
                    s.refused = Refused::Join;
                }
            }
            Action::Leave => {
                s.joiner = Joiner::None;
                if last.pc[0] == RunPc::Joined {
                    s.pc[0] = RunPc::Closing;
                }
            }
            Action::Cancel(r) => s.pc[r as usize] = RunPc::Closing,
            Action::Stop(r) => {
                let r = r as usize;
                s.pc[r] = if last.pc[r] == RunPc::Live {
                    RunPc::Draining
                } else {
                    last.end_use(*self, r)
                };
            }
            Action::Fork(r) => s.pc[r as usize] = RunPc::Making,
            Action::ReferChild(r) => {
                s.pc[r as usize] = RunPc::Referred;
                s.child = Child::Pending;
            }
            Action::Handoff(r) => {
                let r = r as usize;
                s.pc[r] = last.end_use(*self, r);
                let accept = last.name == Name::Shared || !self.on(Rule::CheckFork);
                s.child = if accept { Child::Held } else { Child::Aborted };
                s.bad = last.bad || (accept && last.name != Name::Shared);
            }
            Action::AbortChild => s.child = Child::Aborted,
            Action::DropChild => s.child = Child::Gone,
            Action::Release(r) => {
                let r = r as usize;
                if !last.holds(r) {
                    s.pc[r] = RunPc::Closed;
                }
                let kb = self.key_bit(r);
                s.refs &= !kb;
                s.index &= !kb;
            }
            Action::LateDelete => {
                let kb0 = self.key_bit(0);
                s.refs &= !kb0;
                s.index &= !kb0;
                s.late = true;
            }
            Action::Partition => {
                s.host = if last.host == Host::Up { Host::Offline } else { Host::Up };
            }
            Action::Crash => {
                s.host = Host::Dead;
                s.joiner = Joiner::None;
                s.pc = [RunPc::Dead; 2];
            }
            Action::Retire => {
                s.host = Host::Retired;
                s.refs = last.refs & !last.index;
                s.index = 0;
            }
            Action::Reap => s.refs = 0,
            Action::ColdRead => s.cold = true,
            Action::StartScan => s.scan = Scan::Absent,
            Action::Inspect => {
                let active = self.on(Rule::CheckOwner) && last.pc[0] != RunPc::Closing;
                let unseen = self.on(Rule::ObservePut) && (last.refs & 1) == 0;
                s.scan = if active {
                    Scan::Kept
                } else if unseen {
                    Scan::Waiting
                } else {
                    Scan::Cleaned
                };
                if !active && !unseen {
                    s.refs &= !1;
                    s.index &= !1;
                }
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("Authorized", |_, s: &State| s.authorized()),
            Property::always("Protected", |m: &Self, s: &State| s.protected(*m)),
            Property::always("ColdBytes", |_, s: &State| s.cold_bytes()),
            Property::always("Tracked", |_, s: &State| s.tracked()),
            Property::always("LateSafe", |m: &Self, s: &State| s.late_safe(*m)),
        ]
    }
}

pub fn fairness() -> crate::liveness::Fairness<State, Action> {
    crate::liveness::Fairness::<State, Action>::new()
        .wf(|s, a| s.host == Host::Offline && matches!(a, Action::Partition))
        .wf(|_, a| matches!(a, Action::Retire))
        .wf(|_, a| matches!(a, Action::Reap))
        .wf(|_, a| matches!(a, Action::AbortChild))
        .wf(|_, a| matches!(a, Action::BeginPass))
        .wf(|_, a| matches!(a, Action::FinishSurvey))
        .wf(|_, a| matches!(a, Action::Apply))
        .wf(|_, a| matches!(a, Action::Land(0)))
        .wf(|_, a| matches!(a, Action::Land(1)))
        .wf(|_, a| matches!(a, Action::Cancel(0)))
        .wf(|_, a| matches!(a, Action::Cancel(1)))
        .sf(|_, a| matches!(a, Action::Release(0)))
        .sf(|_, a| matches!(a, Action::Release(1)))
}

pub fn check_reclaim(model: VersionReadersModel) -> crate::liveness::LivenessResult {
    let f = fairness();
    crate::liveness::check_leads_to(
        &model,
        |s| !s.named() && s.moved && !s.needed(),
        |s| !s.bytes && s.refs == 0 && s.pending == 0,
        &f,
    )
}

pub fn run_all(threads: usize) {
    use crate::check::{check_intact, check_mutation, check_reaches};

    let (unique, _) = check_intact(VersionReadersModel::INTACT, threads);
    assert_eq!(unique, 198_651);

    // Safety mutations.
    let mutations: &[(Rule, &'static str, fn(&VersionReadersModel, &State) -> bool)] = &[
        (Rule::CheckFork, "Authorized", |_, s| s.authorized()),
        (Rule::CheckOwner, "Protected", |m, s| s.protected(*m)),
        (Rule::Drain, "Protected", |m, s| s.protected(*m)),
        (Rule::ExactOrigin, "Authorized", |_, s| s.authorized()),
        (Rule::FreshKey, "LateSafe", |m, s| s.late_safe(*m)),
        (Rule::Handoff, "Protected", |m, s| s.protected(*m)),
        (Rule::HoldReservation, "Protected", |m, s| s.protected(*m)),
        (Rule::IdleOnly, "Protected", |m, s| s.protected(*m)),
        (Rule::JoinClosing, "Protected", |m, s| s.protected(*m)),
        (Rule::ObservePut, "Tracked", |_, s| s.tracked()),
        (Rule::PostCheck, "Authorized", |_, s| s.authorized()),
        (Rule::Reauthorize, "Authorized", |_, s| s.authorized()),
        (Rule::Relist, "ColdBytes", |_, s| s.cold_bytes()),
        (Rule::RetireDead, "Protected", |m, s| s.protected(*m)),
        (Rule::TrackCreate, "Tracked", |_, s| s.tracked()),
    ];
    for &(rule, prop, pred) in mutations {
        let label = format!("version-readers/No{rule:?}");
        check_mutation(&label, VersionReadersModel { omit: Some(rule) }, prop, pred, threads);
    }

    // Liveness (VersionReadersLive.cfg) and liveness mutation (NoReapLate.cfg).
    let live = check_reclaim(VersionReadersModel::INTACT);
    assert!(!live.violated, "VersionReadersLive Reclaim must hold");
    let no_reap = check_reclaim(VersionReadersModel { omit: Some(Rule::ReapLate) });
    assert!(no_reap.violated, "NoReapLate must violate Reclaim");

    // All 18 Reaches* witnesses.
    let witnesses: &[(&'static str, fn(&VersionReadersModel, &State) -> bool)] = &[
        ("ReachesColdRead", |_, s| s.cold),
        ("ReachesRejectedHit", |_, s| {
            s.refused == Refused::Join && s.name == Name::Private && (s.holds(0) || s.holds(1))
        }),
        ("ReachesMismatch", |_, s| s.refused == Refused::Other),
        ("ReachesFailedReclaim", |_, s| {
            s.refused == Refused::Gone
                && s.pc[0] == RunPc::Closed
                && s.pc[1] == RunPc::New
                && !s.bytes
                && s.refs == 0
        }),
        ("ReachesReopen", |_, s| s.late && s.pc[1] == RunPc::Live && (s.refs & 2) != 0),
        ("ReachesDraining", |_, s| s.cold && s.pc[0] == RunPc::Draining && s.name == Name::Gone),
        ("ReachesHandoff", |_, s| {
            s.child == Child::Held
                && s.refs == 0
                && s.name == Name::Gone
                && s.moved
                && s.swept
                && s.bytes
        }),
        ("ReachesRefusedFork", |_, s| {
            s.child == Child::Aborted && s.name == Name::Private && s.host == Host::Up
        }),
        ("ReachesOutage", |_, s| {
            s.host == Host::Offline
                && s.pc[0] == RunPc::Live
                && s.name == Name::Gone
                && s.swept
                && s.bytes
        }),
        ("ReachesIdleRotation", |_, s| {
            s.host == Host::Retired
                && s.pc[0] == RunPc::Closing
                && (s.pending & 1) != 0
                && s.index == 0
        }),
        ("ReachesRetirement", |_, s| s.host == Host::Retired && s.cold && !s.bytes && s.refs == 0),
        ("ReachesLatePut", |_, s| s.host == Host::Retired && s.refs != 0 && s.index == 0),
        ("ReachesCancelledPut", |_, s| {
            s.pc[0] == RunPc::Closing && (s.pending & 1) != 0 && (s.index & 1) != 0
        }),
        ("ReachesJoin", |_, s| {
            s.pc[0] == RunPc::Joined
                && s.joiner == Joiner::Reading
                && s.name == Name::Gone
                && s.swept
                && (s.refs & 1) != 0
        }),
        ("ReachesReservation", |_, s| {
            s.pc[0] == RunPc::Joined && s.joiner == Joiner::Reserved && (s.refs & 1) != 0
        }),
        ("ReachesPendingScan", |_, s| {
            s.scan == Scan::Waiting
                && s.pc[0] == RunPc::Closing
                && (s.refs & 1) != 0
                && (s.index & 1) != 0
        }),
        ("ReachesConcurrentScan", |_, s| {
            s.scan == Scan::Kept && s.pc[0] == RunPc::Live && (s.refs & 1) != 0
        }),
        ("ReachesLastRelease", |_, s| {
            s.cold && s.child == Child::Gone && s.host == Host::Up && s.refs == 0 && !s.bytes
        }),
    ];
    for &(name, pred) in witnesses {
        check_reaches(name, VersionReadersModel::INTACT, name, pred, threads);
    }
}
