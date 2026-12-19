// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright model for ephemeral-to-bucket promotion and `collector::abandon` handoff.

use stateright::{Model, Property};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub clone_ref_before_retire_ephemeral: bool,
    pub decomm_barrier: bool,
    pub upload_before_flip: bool,
    pub marker_before_upload: bool,
    pub retire_only_after_flip: bool,
    pub incarnation_match: bool,
    pub transfer_head_on_migrate: bool,
    pub abandon_prefixes: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        clone_ref_before_retire_ephemeral: true,
        decomm_barrier: true,
        upload_before_flip: true,
        marker_before_upload: true,
        retire_only_after_flip: true,
        incarnation_match: true,
        transfer_head_on_migrate: true,
        abandon_prefixes: true,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PromoteModel {
    pub max_commits: u8,
    pub max_crashes: u8,
    pub max_losses: u8,
    pub max_passes: u8,
    pub rules: Rules,
}

impl PromoteModel {
    pub const DEFAULT: Self =
        Self { max_commits: 2, max_crashes: 2, max_losses: 1, max_passes: 2, rules: Rules::ALL };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Phase {
    Serving,
    Down,
    Starting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum LocalState {
    Ephemeral,
    HeadCreated,
    RefWritten,
    Committing,
    Uploaded,
    Bucket,
    Lost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HeadState {
    None,
    Ready,
    Uploaded,
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum GPhase {
    Idle,
    Read,
    Listed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    pub named: bool,
    pub data: bool,
    pub eref: bool,
    pub eref_inc: u8,
    pub cref: bool,
    pub decomm: u8,
    pub inc: u8,
    pub phase: Phase,
    pub lst: LocalState,
    pub llog: u8,
    pub told: u8,
    pub head: HeadState,
    pub head_inc: u8,
    pub hlog: u8,
    pub gphase: GPhase,
    pub gnamed: bool,
    pub grefs: bool,
    pub passes: u8,
    pub crashes: u8,
    pub losses: u8,
    pub migrations: u8,
    pub transferred: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    Drop,
    GcRead,
    GcList,
    GcDelete,
    Commit,
    PromoteHead,
    PromoteRef,
    PromoteMark,
    PromoteUpload,
    PromoteFlip,
    PromoteRetireEphemeral,
    Crash,
    Start,
    Retire,
    LoseDisk,
    MigrateHost,
    DecommissionWriteTombstone(u8),
    DecommissionOrGcRetireEphemeral,
    ChildGcAbandonPromotion,
}

impl State {
    fn is_decomm(&self, k: u8) -> bool {
        (self.decomm & (1u8 << k)) != 0
    }

    pub fn nothing_needed_gone(&self) -> bool {
        let ephem_ok = !(matches!(
            self.lst,
            LocalState::Ephemeral
                | LocalState::RefWritten
                | LocalState::Committing
                | LocalState::Uploaded
        ) && !self.is_decomm(self.inc))
            || self.data;
        let promoted_ok =
            !(self.lst == LocalState::Bucket || self.head == HeadState::Uploaded) || self.data;
        ephem_ok && promoted_ok
    }

    pub fn promoted_loses_nothing(&self) -> bool {
        self.lst != LocalState::Bucket
            || (self.head == HeadState::Uploaded && self.hlog >= self.told)
    }

    pub fn live_promotion_not_deleted(&self) -> bool {
        !(matches!(
            self.lst,
            LocalState::Ephemeral
                | LocalState::HeadCreated
                | LocalState::RefWritten
                | LocalState::Committing
        ) && !self.is_decomm(self.inc))
            || self.head != HeadState::Deleted
    }
}

impl Model for PromoteModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State {
            named: true,
            data: true,
            eref: true,
            eref_inc: 1,
            cref: false,
            decomm: 0,
            inc: 1,
            phase: Phase::Serving,
            lst: LocalState::Ephemeral,
            llog: 0,
            told: 0,
            head: HeadState::None,
            head_inc: 0,
            hlog: 0,
            gphase: GPhase::Idle,
            gnamed: true,
            grefs: false,
            passes: 0,
            crashes: 0,
            losses: 0,
            migrations: 0,
            transferred: false,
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
        if s.phase == Phase::Serving && s.lst == LocalState::Ephemeral && s.llog < self.max_commits
        {
            actions.push(Action::Commit);
        }
        if s.phase == Phase::Serving
            && matches!(s.lst, LocalState::Ephemeral | LocalState::Committing)
            && !s.is_decomm(s.inc)
            && matches!(s.head, HeadState::None | HeadState::Ready)
        {
            actions.push(Action::PromoteHead);
        }
        if s.phase == Phase::Serving && s.lst == LocalState::HeadCreated {
            actions.push(Action::PromoteRef);
        }
        if s.phase == Phase::Serving && s.lst == LocalState::RefWritten {
            actions.push(Action::PromoteMark);
        }
        if s.phase == Phase::Serving
            && s.head == HeadState::Ready
            && s.head_inc == s.inc
            && if self.rules.marker_before_upload {
                s.lst == LocalState::Committing
            } else {
                matches!(s.lst, LocalState::RefWritten | LocalState::Committing)
            }
        {
            actions.push(Action::PromoteUpload);
        }
        if s.phase == Phase::Serving {
            let can_flip = if self.rules.upload_before_flip {
                s.lst == LocalState::Uploaded
                    || (matches!(s.lst, LocalState::Ephemeral | LocalState::Committing)
                        && s.head == HeadState::Uploaded)
            } else {
                matches!(
                    s.lst,
                    LocalState::RefWritten | LocalState::Committing | LocalState::Uploaded
                ) || (matches!(s.lst, LocalState::Ephemeral | LocalState::Committing)
                    && s.head == HeadState::Uploaded)
            };
            if can_flip {
                actions.push(Action::PromoteFlip);
            }
        }
        if s.phase == Phase::Serving
            && s.eref
            && if self.rules.clone_ref_before_retire_ephemeral {
                s.lst == LocalState::Bucket
            } else {
                matches!(
                    s.lst,
                    LocalState::Ephemeral | LocalState::HeadCreated | LocalState::Bucket
                )
            }
        {
            actions.push(Action::PromoteRetireEphemeral);
        }
        if s.phase == Phase::Serving && s.crashes < self.max_crashes {
            actions.push(Action::Crash);
        }
        if s.phase == Phase::Down
            && !(s.is_decomm(s.inc)
                && matches!(s.lst, LocalState::Ephemeral | LocalState::Committing))
        {
            actions.push(Action::Start);
        }
        if s.phase == Phase::Starting {
            actions.push(Action::Retire);
        }
        if s.losses < self.max_losses {
            actions.push(Action::LoseDisk);
        }
        if s.phase == Phase::Serving
            && s.migrations < 1
            && matches!(
                s.lst,
                LocalState::Ephemeral | LocalState::HeadCreated | LocalState::RefWritten
            )
            && !s.is_decomm(s.inc)
        {
            actions.push(Action::MigrateHost);
        }
        for k in 1..=s.inc {
            if !s.is_decomm(k) && (k < s.inc || s.lst == LocalState::HeadCreated) {
                actions.push(Action::DecommissionWriteTombstone(k));
            }
        }
        if s.eref && s.is_decomm(s.eref_inc) {
            actions.push(Action::DecommissionOrGcRetireEphemeral);
        }
        if s.head == HeadState::Ready
            && if self.rules.incarnation_match { s.is_decomm(s.head_inc) } else { s.decomm != 0 }
        {
            actions.push(Action::ChildGcAbandonPromotion);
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
                s.grefs = last.eref || last.cref;
            }
            Action::GcDelete => {
                s.data = last.data && (last.gnamed || last.grefs);
                s.gphase = GPhase::Idle;
            }
            Action::Commit => {
                s.llog += 1;
                s.told += 1;
            }
            Action::PromoteHead => {
                s.head = HeadState::Ready;
                s.head_inc = last.inc;
                s.lst = LocalState::HeadCreated;
            }
            Action::PromoteRef => {
                s.cref = true;
                if self.rules.decomm_barrier && last.is_decomm(last.inc) {
                    if last.head == HeadState::Ready && last.head_inc == last.inc {
                        s.head = HeadState::Deleted;
                        s.head_inc = 0;
                    }
                    s.lst = LocalState::Lost;
                } else {
                    s.lst = LocalState::RefWritten;
                }
            }
            Action::PromoteMark => s.lst = LocalState::Committing,
            Action::PromoteUpload => {
                s.head = HeadState::Uploaded;
                s.head_inc = 0;
                s.hlog = last.llog;
                s.lst = LocalState::Uploaded;
            }
            Action::PromoteFlip => s.lst = LocalState::Bucket,
            Action::PromoteRetireEphemeral => {
                s.eref = false;
                s.eref_inc = 0;
            }
            Action::Crash => {
                s.crashes += 1;
                s.phase = Phase::Down;
                s.lst = match last.lst {
                    LocalState::Bucket | LocalState::Lost | LocalState::Committing => last.lst,
                    LocalState::Uploaded if self.rules.marker_before_upload => {
                        LocalState::Committing
                    }
                    _ => LocalState::Ephemeral,
                };
            }
            Action::Start => s.phase = Phase::Starting,
            Action::Retire => {
                if last.eref
                    && last.eref_inc == last.inc
                    && (!self.rules.retire_only_after_flip
                        || matches!(last.lst, LocalState::Bucket | LocalState::Lost))
                {
                    s.eref = false;
                    s.eref_inc = 0;
                }
                s.phase = Phase::Serving;
            }
            Action::LoseDisk => {
                s.losses += 1;
                s.inc += 1;
                s.phase = Phase::Down;
                s.lst = LocalState::Lost;
            }
            Action::MigrateHost => {
                let next_inc = last.inc + 1;
                s.migrations += 1;
                s.inc = next_inc;
                s.eref_inc = if last.eref { next_inc } else { 0 };
                if last.head == HeadState::Ready && self.rules.transfer_head_on_migrate {
                    s.head_inc = next_inc;
                }
                s.transferred =
                    last.transferred || (last.head == HeadState::Ready && s.head_inc == next_inc);
                s.lst = LocalState::Ephemeral;
            }
            Action::DecommissionWriteTombstone(k) => {
                s.decomm |= 1u8 << k;
            }
            Action::DecommissionOrGcRetireEphemeral => {
                s.eref = false;
                s.eref_inc = 0;
            }
            Action::ChildGcAbandonPromotion => {
                s.head = HeadState::Deleted;
                s.head_inc = 0;
                s.cref = false;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("NothingNeededGone", |_, s: &State| s.nothing_needed_gone()),
            Property::always("PromotedLosesNothing", |_, s: &State| s.promoted_loses_nothing()),
            Property::always("LivePromotionNotDeleted", |_, s: &State| {
                s.live_promotion_not_deleted()
            }),
        ]
    }
}

pub fn run_all(threads: usize) {
    use crate::check::{check_intact, check_mutation, check_reaches};

    let (unique, _) = check_intact(PromoteModel::DEFAULT, threads);
    assert_eq!(unique, 83_775);

    let mutations: &[(&str, Rules, &'static str, fn(&PromoteModel, &State) -> bool)] = &[
        (
            "promote/NoCloneRefBeforeRetireEphemeral",
            Rules { clone_ref_before_retire_ephemeral: false, ..Rules::ALL },
            "NothingNeededGone",
            |_, s| s.nothing_needed_gone(),
        ),
        (
            "promote/NoDecommBarrier",
            Rules { decomm_barrier: false, ..Rules::ALL },
            "NothingNeededGone",
            |_, s| s.nothing_needed_gone(),
        ),
        (
            "promote/NoUploadBeforeFlip",
            Rules { upload_before_flip: false, ..Rules::ALL },
            "PromotedLosesNothing",
            |_, s| s.promoted_loses_nothing(),
        ),
        (
            "promote/NoMarkerBeforeUpload",
            Rules { marker_before_upload: false, ..Rules::ALL },
            "PromotedLosesNothing",
            |_, s| s.promoted_loses_nothing(),
        ),
        (
            "promote/NoRetireOnlyAfterFlip",
            Rules { retire_only_after_flip: false, ..Rules::ALL },
            "NothingNeededGone",
            |_, s| s.nothing_needed_gone(),
        ),
        (
            "promote/NoIncarnationMatch",
            Rules { incarnation_match: false, ..Rules::ALL },
            "LivePromotionNotDeleted",
            |_, s| s.live_promotion_not_deleted(),
        ),
        (
            "promote/NoTransferHeadOnMigrate",
            Rules { transfer_head_on_migrate: false, ..Rules::ALL },
            "LivePromotionNotDeleted",
            |_, s| s.live_promotion_not_deleted(),
        ),
    ];
    for &(label, rules, prop, pred) in mutations {
        check_mutation(label, PromoteModel { rules, ..PromoteModel::DEFAULT }, prop, pred, threads);
    }

    check_reaches(
        "promote/ReachesPromotedAfterDrop",
        PromoteModel::DEFAULT,
        "PromotedAfterDrop",
        |_, s| s.lst == LocalState::Bucket && !s.named && !s.eref && s.data,
        threads,
    );
    check_reaches(
        "promote/ReachesTransferAndDecomm",
        PromoteModel::DEFAULT,
        "TransferAndDecomm",
        |_, s| {
            s.transferred
                && s.head == HeadState::Ready
                && s.head_inc == 2
                && s.is_decomm(1)
                && s.lst == LocalState::Ephemeral
        },
        threads,
    );

    // Paged-listing handoff projection (`PromoteHandoff`, `NoAbandonPrefixes`,
    // `ReachesAbandonHandoff`, `ReachesDeadStagedAbandon`).
    let (u_handoff, _) = check_intact(AbandonHandoffModel::DEFAULT, threads);
    assert_eq!(u_handoff, 24);
    check_mutation(
        "promote/NoAbandonPrefixes",
        AbandonHandoffModel {
            rules: Rules { abandon_prefixes: false, ..Rules::ALL },
            ..AbandonHandoffModel::DEFAULT
        },
        "LivePromotionNotDeleted",
        |_, s| s.live_promotion_not_deleted(),
        threads,
    );
    check_reaches(
        "promote/ReachesAbandonHandoff",
        AbandonHandoffModel::DEFAULT,
        "PagedAbandonHandoff",
        |_, s| {
            s.transferred
                && !s.eref
                && s.gnamed
                && s.cref
                && s.head == HeadState::Ready
                && s.gphase == GPhase::Idle
                && s.passes > 0
        },
        threads,
    );
    check_reaches(
        "promote/ReachesDeadStagedAbandon",
        AbandonHandoffModel::DEFAULT,
        "DeadStagedAbandon",
        |_, s| {
            s.lst == LocalState::Lost
                && s.head == HeadState::Deleted
                && !s.cref
                && s.gphase == GPhase::Idle
                && s.passes > 0
        },
        threads,
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AbandonHandoffModel {
    pub max_passes: u8,
    pub rules: Rules,
}

impl AbandonHandoffModel {
    pub const DEFAULT: Self = Self { max_passes: 1, rules: Rules::ALL };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AbandonHandoffAction {
    MigrateWriteTarget,
    MigrateRetireSource,
    ScanSinglePage,
    ScanPage1,
    ScanPage2,
    Decide,
}

impl Model for AbandonHandoffModel {
    type State = State;
    type Action = AbandonHandoffAction;

    fn init_states(&self) -> Vec<Self::State> {
        let base = State {
            named: false,
            data: true,
            eref: false,
            eref_inc: 0,
            cref: true,
            decomm: 1u8 << 1,
            inc: 1,
            phase: Phase::Serving,
            lst: LocalState::Lost,
            llog: 0,
            told: 0,
            head: HeadState::Ready,
            head_inc: 1,
            hlog: 0,
            gphase: GPhase::Idle,
            gnamed: false,
            grefs: false,
            passes: 0,
            crashes: 0,
            losses: 0,
            migrations: 0,
            transferred: false,
        };
        vec![State { lst: LocalState::Ephemeral, eref: true, eref_inc: 2, inc: 2, ..base }, base]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.lst == LocalState::Ephemeral && s.eref && !s.gnamed && s.migrations == 0 {
            actions.push(AbandonHandoffAction::MigrateWriteTarget);
        }
        if s.lst == LocalState::Ephemeral && s.eref && s.gnamed {
            actions.push(AbandonHandoffAction::MigrateRetireSource);
        }
        if self.rules.abandon_prefixes && s.gphase == GPhase::Idle && s.passes < self.max_passes {
            actions.push(AbandonHandoffAction::ScanSinglePage);
        }
        if s.gphase == GPhase::Idle && s.passes < self.max_passes {
            actions.push(AbandonHandoffAction::ScanPage1);
        }
        if s.gphase == GPhase::Read {
            actions.push(AbandonHandoffAction::ScanPage2);
        }
        if s.gphase == GPhase::Listed {
            actions.push(AbandonHandoffAction::Decide);
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            AbandonHandoffAction::MigrateWriteTarget => {
                s.gnamed = true;
                s.migrations = 1;
                s.transferred = last.gphase == GPhase::Read;
            }
            AbandonHandoffAction::MigrateRetireSource => {
                s.eref = false;
                s.inc = 3;
                s.eref_inc = 3;
                s.transferred = last.transferred && last.gphase == GPhase::Read;
            }
            AbandonHandoffAction::ScanSinglePage => {
                s.gphase = GPhase::Listed;
                s.passes = last.passes + 1;
                s.grefs = last.eref || last.gnamed;
            }
            AbandonHandoffAction::ScanPage1 => {
                s.gphase = GPhase::Read;
                s.passes = last.passes + 1;
                s.grefs = if self.rules.abandon_prefixes { true } else { last.gnamed };
            }
            AbandonHandoffAction::ScanPage2 => {
                s.gphase = GPhase::Listed;
                s.grefs = last.grefs || if self.rules.abandon_prefixes { true } else { last.eref };
            }
            AbandonHandoffAction::Decide => {
                if !last.grefs {
                    s.head = HeadState::Deleted;
                    s.head_inc = 0;
                    s.cref = false;
                }
                s.gphase = GPhase::Idle;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::always("LivePromotionNotDeleted", |_, s: &State| {
            s.live_promotion_not_deleted()
        })]
    }
}
