// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/fdisk-reclaim/FdiskReclaim.tla`.

use stateright::{Model, Property};

pub const LAZY: u8 = 3;
pub const ABSENT: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Rule {
    WpUnpopulated,
    ClearLazy,
    HoldWp,
    PrivateScan,
    Compare,
    PendingFence,
    CommitFence,
    DiscardDrain,
    Overlay,
    LazyOnly,
    SealedListing,
    AbortIsolation,
    KeepCopy,
    DurableBarrier,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct FdiskReclaimModel {
    pub omit: Option<Rule>,
}

impl FdiskReclaimModel {
    pub const INTACT: Self = Self { omit: None };

    fn on(self, rule: Rule) -> bool {
        self.omit != Some(rule)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Rc {
    Idle,
    Selected,
    Armed,
    Scanned,
    Clean,
    Skip,
    Mapped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum WorkerPc {
    Idle,
    Fast,
    Slow,
    Partial,
    Queued,
    Stream,
    Sync,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Mode {
    None,
    Ordered,
    Durable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    pub mem: u8,
    pub want: u8,
    pub trim: bool,
    pub vq_lazy: bool,
    pub rc: Rc,
    pub scanned: bool,
    pub waiting: u8,
    pub listing: u8,
    pub listed_epoch: u8,
    pub q: WorkerPc,
    pub mode: Mode,
    pub buf: u8,
    pub snap: u8,
    pub epoch: u8,
    pub disk: u8,
    pub stable: u8,
    pub saved: u8,
    pub ordered: u8,
    pub ordered_data: u8,
    pub ack: u8,
    pub ack_data: u8,
    pub crashed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    Store(u8),
    Discard,
    Prepare,
    HotMap,
    Apply,
    Select,
    Arm,
    Scan,
    Verify,
    Remap,
    Release,
    Copy { fast: bool, mode: Mode },
    Stage,
    Abort,
    Enqueue,
    Publish,
    Sync,
    Crash,
}

impl State {
    pub fn base(&self) -> u8 {
        if self.trim { 0 } else { self.disk }
    }

    pub fn visible(&self) -> u8 {
        if self.mem == LAZY {
            self.base()
        } else if self.mem == ABSENT {
            0
        } else {
            self.mem
        }
    }

    pub fn protected(&self) -> bool {
        matches!(self.rc, Rc::Armed | Rc::Scanned | Rc::Clean | Rc::Skip | Rc::Mapped)
    }

    pub fn open_stage(&self) -> bool {
        matches!(self.q, WorkerPc::Partial | WorkerPc::Stream)
    }

    pub fn queued(&self) -> bool {
        matches!(self.q, WorkerPc::Queued | WorkerPc::Stream)
    }

    pub fn live_bytes(&self) -> bool {
        self.crashed || self.visible() == self.want
    }

    pub fn sealed_only(&self) -> bool {
        self.crashed || self.listed_epoch <= self.epoch
    }

    pub fn exclusive(&self) -> bool {
        !self.protected() || self.q == WorkerPc::Idle
    }

    pub fn ordered_retained(&self) -> bool {
        self.crashed
            || if self.ordered > self.epoch {
                self.queued() && self.buf == self.ordered_data
            } else {
                self.ordered != self.epoch || self.disk == self.ordered_data
            }
    }

    pub fn durable_retained(&self) -> bool {
        (!self.crashed || self.epoch >= self.ack)
            && !(self.ack > 0 && self.epoch == self.ack && self.disk != self.ack_data)
    }
}

impl Model for FdiskReclaimModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State {
            mem: LAZY,
            want: 1,
            trim: false,
            vq_lazy: true,
            rc: Rc::Idle,
            scanned: false,
            waiting: 0,
            listing: LAZY,
            listed_epoch: 0,
            q: WorkerPc::Idle,
            mode: Mode::None,
            buf: 0,
            snap: 0,
            epoch: 0,
            disk: 1,
            stable: 0,
            saved: 1,
            ordered: 0,
            ordered_data: 1,
            ack: 0,
            ack_data: 1,
            crashed: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.crashed {
            return;
        }
        if s.mem != LAZY {
            for v in [1u8, 2] {
                if s.waiting == 0 || s.waiting == v {
                    actions.push(Action::Store(v));
                }
            }
        }
        if s.rc == Rc::Idle
            && ((s.q == WorkerPc::Idle && s.listing == LAZY) || !self.on(Rule::DiscardDrain))
        {
            actions.push(Action::Discard);
        }
        if s.listing == LAZY && s.rc == Rc::Idle {
            actions.push(Action::Prepare);
        }
        if s.mem == LAZY && s.rc == Rc::Idle {
            actions.push(Action::HotMap);
        }
        if s.listing != LAZY {
            actions.push(Action::Apply);
        }
        if s.rc == Rc::Idle
            && s.mem != LAZY
            && s.listing == LAZY
            && matches!(s.q, WorkerPc::Idle | WorkerPc::Fast)
        {
            actions.push(Action::Select);
        }
        if s.rc == Rc::Selected && (s.q == WorkerPc::Idle || !self.on(Rule::PendingFence)) {
            actions.push(Action::Arm);
        }
        if s.rc == Rc::Armed {
            actions.push(Action::Scan);
        }
        if s.rc == Rc::Scanned {
            actions.push(Action::Verify);
        }
        if s.rc == Rc::Clean {
            actions.push(Action::Remap);
        }
        if matches!(s.rc, Rc::Skip | Rc::Mapped) {
            actions.push(Action::Release);
        }
        if s.q == WorkerPc::Idle
            && s.epoch < 2
            && (matches!(s.rc, Rc::Idle | Rc::Selected) || !self.on(Rule::CommitFence))
            && (s.mem != LAZY || s.trim)
        {
            for mode in [Mode::Ordered, Mode::Durable] {
                if !s.trim {
                    actions.push(Action::Copy { fast: true, mode });
                }
                actions.push(Action::Copy { fast: false, mode });
            }
        }
        if s.q == WorkerPc::Slow {
            actions.push(Action::Stage);
        }
        if s.q == WorkerPc::Partial {
            actions.push(Action::Abort);
        }
        if matches!(s.q, WorkerPc::Fast | WorkerPc::Partial) {
            actions.push(Action::Enqueue);
        }
        if s.queued() {
            actions.push(Action::Publish);
        }
        if s.q == WorkerPc::Sync {
            actions.push(Action::Sync);
        }
        actions.push(Action::Crash);
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::Store(value) => {
                let hold = last.protected()
                    && if last.mem == ABSENT {
                        self.on(Rule::WpUnpopulated)
                    } else {
                        self.on(Rule::HoldWp)
                    };
                if hold {
                    s.waiting = value;
                } else {
                    s.waiting = 0;
                    s.mem = value;
                    s.want = value;
                }
            }
            Action::Discard => {
                s.mem = if last.mem == LAZY { LAZY } else { ABSENT };
                s.want = 0;
                s.trim = true;
            }
            Action::Prepare => {
                let leaked = last.open_stage() && !self.on(Rule::SealedListing);
                s.listing = if leaked {
                    last.buf
                } else if last.trim && self.on(Rule::Overlay) {
                    0
                } else {
                    last.disk
                };
                s.listed_epoch = if leaked { last.epoch + 1 } else { last.epoch };
            }
            Action::HotMap => {
                s.vq_lazy = !self.on(Rule::ClearLazy);
                let b = last.base();
                s.mem = if b == 0 { ABSENT } else { b };
            }
            Action::Apply => {
                if last.listed_epoch == last.epoch && last.mem == LAZY {
                    s.vq_lazy = !self.on(Rule::ClearLazy);
                }
                if last.listed_epoch == last.epoch && (last.mem == LAZY || !self.on(Rule::LazyOnly))
                {
                    s.mem = if last.listing == 0 { ABSENT } else { last.listing };
                }
                s.listing = LAZY;
                s.listed_epoch = 0;
            }
            Action::Select => s.rc = Rc::Selected,
            Action::Arm => s.rc = Rc::Armed,
            Action::Scan => {
                s.scanned = last.mem != ABSENT && self.on(Rule::PrivateScan);
                s.rc = Rc::Scanned;
            }
            Action::Verify => {
                s.rc = if last.scanned && last.mem != last.base() && self.on(Rule::Compare) {
                    Rc::Skip
                } else {
                    Rc::Clean
                };
            }
            Action::Remap => {
                s.mem = LAZY;
                s.rc = Rc::Mapped;
            }
            Action::Release => {
                s.rc = Rc::Idle;
                s.scanned = false;
                s.vq_lazy = last.rc == Rc::Mapped;
            }
            Action::Copy { fast, mode } => {
                s.q = if fast { WorkerPc::Fast } else { WorkerPc::Slow };
                s.mode = mode;
                s.buf = if fast && last.vq_lazy { last.disk } else { last.visible() };
                s.snap = last.want;
            }
            Action::Stage => s.q = WorkerPc::Partial,
            Action::Abort => {
                s.q = WorkerPc::Idle;
                s.mode = Mode::None;
                s.buf = 0;
                s.snap = 0;
                if !self.on(Rule::AbortIsolation) {
                    s.disk = last.buf;
                }
            }
            Action::Enqueue => {
                s.q = if last.q == WorkerPc::Fast { WorkerPc::Queued } else { WorkerPc::Stream };
                if last.mode == Mode::Ordered {
                    s.ordered = last.epoch + 1;
                    s.ordered_data = last.snap;
                    if !self.on(Rule::KeepCopy) {
                        s.buf = last.visible();
                    }
                }
                if last.mode == Mode::Durable && !self.on(Rule::DurableBarrier) {
                    s.ack = last.epoch + 1;
                    s.ack_data = last.snap;
                }
            }
            Action::Publish => {
                s.epoch = last.epoch + 1;
                s.disk = last.buf;
                s.q = WorkerPc::Sync;
                s.trim = false;
            }
            Action::Sync => {
                s.stable = last.epoch;
                s.saved = last.disk;
                if last.mode == Mode::Durable {
                    s.ack = last.epoch;
                    s.ack_data = last.snap;
                }
                s.q = WorkerPc::Idle;
                s.mode = Mode::None;
                s.buf = 0;
                s.snap = 0;
            }
            Action::Crash => {
                s.crashed = true;
                s.epoch = last.stable;
                s.disk = last.saved;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("LiveBytes", |_, s: &State| s.live_bytes()),
            Property::always("SealedOnly", |_, s: &State| s.sealed_only()),
            Property::always("Exclusive", |_, s: &State| s.exclusive()),
            Property::always("OrderedRetained", |_, s: &State| s.ordered_retained()),
            Property::always("DurableRetained", |_, s: &State| s.durable_retained()),
        ]
    }
}

pub fn run_all(threads: usize) {
    use crate::check::{check_intact, check_mutation, check_reaches};

    let (unique, _) = check_intact(FdiskReclaimModel::INTACT, threads);
    assert_eq!(unique, 18_944);

    // Mutations: omitting any rule violates its guarded invariant.
    let mutations: &[(Rule, &'static str, fn(&FdiskReclaimModel, &State) -> bool)] = &[
        (Rule::AbortIsolation, "DurableRetained", |_, s| s.durable_retained()),
        (Rule::ClearLazy, "OrderedRetained", |_, s| s.ordered_retained()),
        (Rule::CommitFence, "Exclusive", |_, s| s.exclusive()),
        (Rule::Compare, "LiveBytes", |_, s| s.live_bytes()),
        (Rule::DiscardDrain, "LiveBytes", |_, s| s.live_bytes()),
        (Rule::DurableBarrier, "DurableRetained", |_, s| s.durable_retained()),
        (Rule::HoldWp, "LiveBytes", |_, s| s.live_bytes()),
        (Rule::KeepCopy, "OrderedRetained", |_, s| s.ordered_retained()),
        (Rule::LazyOnly, "LiveBytes", |_, s| s.live_bytes()),
        (Rule::Overlay, "LiveBytes", |_, s| s.live_bytes()),
        (Rule::PendingFence, "LiveBytes", |_, s| s.live_bytes()),
        (Rule::PrivateScan, "LiveBytes", |_, s| s.live_bytes()),
        (Rule::SealedListing, "SealedOnly", |_, s| s.sealed_only()),
        (Rule::WpUnpopulated, "LiveBytes", |_, s| s.live_bytes()),
    ];
    for &(rule, prop, pred) in mutations {
        let label = format!("fdisk-reclaim/No{rule:?}");
        check_mutation(&label, FdiskReclaimModel { omit: Some(rule) }, prop, pred, threads);
    }

    // Reachability witnesses (negations of Never* invariants in the intact model).
    let witnesses: &[(&'static str, fn(&FdiskReclaimModel, &State) -> bool)] = &[
        ("ReachesWpUnpopulated", |_, s| {
            s.rc == Rc::Clean && s.mem == ABSENT && !s.scanned && s.waiting == 2
        }),
        ("ReachesClearLazy", |_, s| {
            s.q == WorkerPc::Fast && s.buf == 2 && s.disk == 1 && !s.vq_lazy
        }),
        ("ReachesHoldWp", |_, s| s.rc == Rc::Clean && s.scanned && s.mem == 1 && s.waiting == 2),
        ("ReachesPrivateScan", |_, s| s.rc == Rc::Scanned && s.scanned && s.mem != s.base()),
        ("ReachesCompare", |_, s| s.rc == Rc::Skip && s.want != 0 && s.want != s.base()),
        ("ReachesPendingFence", |_, s| {
            s.rc == Rc::Selected && s.q == WorkerPc::Queued && s.buf != s.base()
        }),
        ("ReachesCommitFence", |_, s| s.rc == Rc::Clean && s.mem == 1 && s.epoch == 0),
        ("ReachesDiscardDrain", |_, s| s.listing == 1 && s.mem == LAZY && s.q == WorkerPc::Idle),
        ("ReachesOverlay", |_, s| s.trim && s.mem == LAZY && s.disk != 0 && s.listing == 0),
        ("ReachesLazyOnly", |_, s| {
            s.listing == 0 && s.mem == 2 && s.want == 2 && s.listed_epoch == s.epoch
        }),
        ("ReachesSealedListing", |_, s| {
            s.q == WorkerPc::Partial && s.listing == s.disk && s.buf != s.disk && !s.trim
        }),
        ("ReachesAbortIsolation", |_, s| {
            s.q == WorkerPc::Partial && s.ack == 1 && s.buf != s.ack_data
        }),
        ("ReachesKeepCopy", |_, s| {
            s.q == WorkerPc::Stream && s.mode == Mode::Ordered && s.buf != s.want
        }),
        ("ReachesDurableBarrier", |_, s| {
            s.crashed
                && s.ack == 1
                && s.mode == Mode::Durable
                && s.q == WorkerPc::Stream
                && s.buf != s.saved
        }),
    ];
    for &(name, pred) in witnesses {
        check_reaches(name, FdiskReclaimModel::INTACT, name, pred, threads);
    }
}
