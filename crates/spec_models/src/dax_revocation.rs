// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/dax-revocation/DaxRevocation.tla`.

use stateright::{Model, Property};

use crate::check::{check_intact, check_mutation, check_reaches};

const SUB1: u8 = 1 << 0;

const fn sub_bit(s: usize) -> u8 {
    1u8 << s
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Rule {
    AtomicPartialDiscard,
    CheckBackedOnCommitHandoff,
    CheckRevokeOnEmptyCommit,
    CheckRevokeOnFault,
    ClearStateOnRevoke,
    CopyBeforeIpc,
    CowBreakBeforeUnmap,
    ReadGuardOnProtNone,
    RetainOnError,
    SkipDirtyAndPinnedReclaim,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct DaxRevocationModel {
    pub omit: Option<Rule>,
}

impl DaxRevocationModel {
    pub const INTACT: Self = Self { omit: None };

    fn on(self, rule: Rule) -> bool {
        self.omit != Some(rule)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Pte {
    None,
    Arena,
    Private,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FaultPc {
    Idle,
    Ipc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CommitPc {
    Idle,
    Copied,
    Written,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum DiscardPc {
    Idle,
    Quiesce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ReclaimPc {
    Idle,
    Quiesce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    // Hardware / OS page table and backing memory
    pub pte: Pte,
    pub arena_live: bool,
    pub page_data: [u8; 2],
    pub disk_data: [u8; 2],
    // Tracker state (`DaxWindowTracker`)
    pub state_tbl: [u8; 2],
    pub revoked: bool,
    pub tracked_arena: bool,
    pub tracked_private: bool,
    pub reclaiming: bool,
    pub pinned: bool,
    pub in_read: bool,
    // Operation state machines
    pub fault_pc: FaultPc,
    pub commit_pc: CommitPc,
    pub commit_sub: u8,
    pub commit_snap: [u8; 2],
    pub pending_dirty: u8,
    pub must_be_durable: u8,
    pub had_transient_err: bool,
    pub discard_pc: DiscardPc,
    pub reclaim_pc: ReclaimPc,
    pub reclaim_did_once: bool,
    // Safety violation latches
    pub segfault: bool,
    pub uaf: bool,
    pub confirmed_after_revoke: bool,
    pub reclaimed_while_pinned: bool,
    pub reclaimed_while_dirty: bool,
    pub lost_dirty: bool,
    // Reachability witnesses
    pub did_fault_read: bool,
    pub did_cow_write: bool,
    pub did_transient_retry: bool,
    pub did_partial_discard: bool,
    pub did_revoke_during_commit: bool,
    pub did_reclaim_refault: bool,
    pub did_revoke_during_fault: bool,
    pub did_unmap_end: bool,
    pub did_unmap_end_commit: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    BeginFault,
    StageMap,
    FinishFaultPublish,
    StartHostRead,
    EndHostRead,
    PinPage,
    UnpinPage,
    GuestWrite(u8),
    BeginCommit,
    CommitWriteOk,
    CommitWriteTransientErr,
    FinishCommit,
    BeginPartialDiscard,
    FinishPartialDiscard,
    BeginReclaim,
    AbortReclaim,
    FinishReclaim,
    StageUnmapKeep,
    StageUnmapEnd,
    StageRemap,
    FullDiscard,
    RevokeAll,
}

impl State {
    pub fn all_mapped(&self) -> bool {
        self.state_tbl[0] != 0 && self.state_tbl[1] != 0
    }

    pub fn any_dirty(&self) -> bool {
        self.state_tbl[0] == 2
            || self.state_tbl[1] == 2
            || self.pending_dirty != 0
            || (self.commit_pc == CommitPc::Copied && self.commit_sub != 0)
    }

    pub fn page_backed(&self) -> bool {
        self.tracked_arena || self.tracked_private
    }

    fn dirty_set(&self) -> u8 {
        let mut set = self.pending_dirty;
        for (i, &st) in self.state_tbl.iter().enumerate() {
            if st == 2 {
                set |= sub_bit(i);
            }
        }
        set
    }

    // Safety invariants

    pub fn no_segfault(&self) -> bool {
        !self.segfault
    }

    pub fn no_use_after_revoke(&self) -> bool {
        !self.uaf
    }

    pub fn no_prot_none_visible(&self) -> bool {
        self.pte != Pte::None || (self.state_tbl[0] == 0 && self.state_tbl[1] == 0)
    }

    pub fn revoked_stays_clean(&self) -> bool {
        !self.revoked || (self.state_tbl[0] == 0 && self.state_tbl[1] == 0)
    }

    pub fn revoked_never_confirms_commit(&self) -> bool {
        !self.confirmed_after_revoke
    }

    pub fn reclaim_safety(&self) -> bool {
        !self.reclaimed_while_pinned && !self.reclaimed_while_dirty
    }

    pub fn durable_after_commit(&self) -> bool {
        !self.lost_dirty
    }
}

impl Model for DaxRevocationModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State {
            pte: Pte::None,
            arena_live: true,
            page_data: [0, 0],
            disk_data: [1, 1],
            state_tbl: [0, 0],
            revoked: false,
            tracked_arena: false,
            tracked_private: false,
            reclaiming: false,
            pinned: false,
            in_read: false,
            fault_pc: FaultPc::Idle,
            commit_pc: CommitPc::Idle,
            commit_sub: 0,
            commit_snap: [0, 0],
            pending_dirty: 0,
            must_be_durable: 0,
            had_transient_err: false,
            discard_pc: DiscardPc::Idle,
            reclaim_pc: ReclaimPc::Idle,
            reclaim_did_once: false,
            segfault: false,
            uaf: false,
            confirmed_after_revoke: false,
            reclaimed_while_pinned: false,
            reclaimed_while_dirty: false,
            lost_dirty: false,
            did_fault_read: false,
            did_cow_write: false,
            did_transient_retry: false,
            did_partial_discard: false,
            did_revoke_during_commit: false,
            did_reclaim_refault: false,
            did_revoke_during_fault: false,
            did_unmap_end: false,
            did_unmap_end_commit: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        // BeginFault
        if s.fault_pc == FaultPc::Idle
            && s.reclaim_pc == ReclaimPc::Idle
            && !s.revoked
            && !s.all_mapped()
        {
            actions.push(Action::BeginFault);
        }

        // StageMap
        if s.fault_pc == FaultPc::Ipc
            && !s.revoked
            && s.arena_live
            && !s.tracked_private
            && !s.reclaiming
            && !s.tracked_arena
        {
            actions.push(Action::StageMap);
        }

        // FinishFaultPublish
        if s.fault_pc == FaultPc::Ipc {
            actions.push(Action::FinishFaultPublish);
        }

        // StartHostRead / EndHostRead
        if !s.in_read && !s.revoked && s.all_mapped() {
            actions.push(Action::StartHostRead);
        }
        if s.in_read {
            actions.push(Action::EndHostRead);
        }

        // PinPage / UnpinPage
        if !s.pinned && !s.revoked && s.page_backed() && !s.reclaiming {
            actions.push(Action::PinPage);
        }
        if s.pinned {
            actions.push(Action::UnpinPage);
        }

        // GuestWrite(s) for s in Sub
        if !s.revoked && s.all_mapped() && s.pte != Pte::None {
            for sub in 0u8..2 {
                if s.state_tbl[sub as usize] != 2 {
                    actions.push(Action::GuestWrite(sub));
                }
            }
        }

        // BeginCommit
        if s.commit_pc == CommitPc::Idle
            && s.discard_pc == DiscardPc::Idle
            && (s.dirty_set() != 0 || s.revoked)
        {
            actions.push(Action::BeginCommit);
        }

        // CommitWriteOk / CommitWriteTransientErr
        if s.commit_pc == CommitPc::Copied {
            actions.push(Action::CommitWriteOk);
            actions.push(Action::CommitWriteTransientErr);
        }

        // FinishCommit
        if s.commit_pc == CommitPc::Written {
            actions.push(Action::FinishCommit);
        }

        // BeginPartialDiscard / FinishPartialDiscard
        if s.discard_pc == DiscardPc::Idle
            && s.commit_pc == CommitPc::Idle
            && !s.revoked
            && s.all_mapped()
        {
            actions.push(Action::BeginPartialDiscard);
        }
        if s.discard_pc == DiscardPc::Quiesce {
            actions.push(Action::FinishPartialDiscard);
        }

        // BeginReclaim / AbortReclaim / FinishReclaim
        if s.reclaim_pc == ReclaimPc::Idle
            && s.fault_pc == FaultPc::Idle
            && !s.reclaim_did_once
            && !s.revoked
            && s.tracked_private
            && !s.reclaiming
            && (!self.on(Rule::SkipDirtyAndPinnedReclaim) || (!s.pinned && !s.any_dirty()))
        {
            actions.push(Action::BeginReclaim);
        }
        if s.reclaim_pc == ReclaimPc::Quiesce {
            actions.push(Action::AbortReclaim);
            if !self.on(Rule::ReadGuardOnProtNone) || !s.in_read {
                actions.push(Action::FinishReclaim);
            }
        }

        // StageUnmapKeep
        if !s.revoked && s.tracked_arena && s.arena_live {
            actions.push(Action::StageUnmapKeep);
        }

        // StageUnmapEnd
        if !s.revoked && s.page_backed() {
            actions.push(Action::StageUnmapEnd);
        }

        // StageRemap
        if !s.revoked && !s.reclaiming && !s.any_dirty() && s.arena_live && s.page_backed() {
            actions.push(Action::StageRemap);
        }

        // FullDiscard
        if !s.revoked
            && s.commit_pc == CommitPc::Idle
            && s.discard_pc == DiscardPc::Idle
            && (s.page_backed() || s.all_mapped())
            && (!self.on(Rule::ReadGuardOnProtNone) || !s.in_read)
        {
            actions.push(Action::FullDiscard);
        }

        // RevokeAll
        if !s.revoked && (!self.on(Rule::ReadGuardOnProtNone) || !s.in_read) {
            actions.push(Action::RevokeAll);
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::BeginFault => {
                s.fault_pc = FaultPc::Ipc;
            }
            Action::StageMap => {
                s.pte = Pte::Arena;
                s.page_data = last.disk_data;
                s.tracked_arena = true;
            }
            Action::FinishFaultPublish => {
                if !last.revoked {
                    if last.page_backed() && !last.reclaiming {
                        for slot in &mut s.state_tbl {
                            if *slot == 0 {
                                *slot = 1;
                            }
                        }
                    } else {
                        s.pte = Pte::Private;
                        s.page_data = [0, 0];
                        s.tracked_private = true;
                        s.reclaiming = false;
                        s.state_tbl = [1, 1];
                    }
                    s.did_reclaim_refault |= last.reclaim_did_once;
                } else {
                    if !self.on(Rule::CheckRevokeOnFault) {
                        s.state_tbl = [1, 1];
                    }
                    s.did_revoke_during_fault = true;
                }
                s.fault_pc = FaultPc::Idle;
            }
            Action::StartHostRead => {
                s.in_read = true;
                s.segfault |= last.pte == Pte::None;
                s.uaf |= last.pte == Pte::Arena && !last.arena_live;
                s.did_fault_read |= last.pte != Pte::None;
            }
            Action::EndHostRead => {
                s.in_read = false;
            }
            Action::PinPage => {
                s.pinned = true;
            }
            Action::UnpinPage => {
                s.pinned = false;
            }
            Action::GuestWrite(sub) => {
                let idx = sub as usize;
                if last.pte == Pte::Arena && !last.arena_live {
                    s.uaf = true;
                }
                s.pte = Pte::Private;
                s.page_data[idx] = 2;
                s.state_tbl[idx] = 2;
                s.tracked_arena = false;
                s.tracked_private = true;
                s.must_be_durable |= sub_bit(idx);
                s.did_cow_write = true;
            }
            Action::BeginCommit => {
                let dirty_set = last.dirty_set();
                if dirty_set == 0 {
                    s.commit_sub = 0;
                    s.commit_snap = last.page_data;
                    s.pending_dirty = 0;
                    s.commit_pc = CommitPc::Written;
                } else if !last.revoked && (last.page_backed() || last.all_mapped()) {
                    for slot in &mut s.state_tbl {
                        if *slot == 2 {
                            *slot = 1;
                        }
                    }
                    s.pending_dirty = 0;
                    s.commit_sub = dirty_set;
                    if self.on(Rule::CopyBeforeIpc) {
                        s.segfault |= last.pte == Pte::None;
                        s.uaf |= last.pte == Pte::Arena && !last.arena_live;
                        s.commit_snap = last.page_data;
                    }
                    s.commit_pc = CommitPc::Copied;
                } else {
                    s.pending_dirty = dirty_set;
                }
            }
            Action::CommitWriteOk => {
                let src = if self.on(Rule::CopyBeforeIpc) {
                    last.commit_snap
                } else {
                    s.segfault |= last.pte == Pte::None;
                    s.uaf |= last.pte == Pte::Arena && !last.arena_live;
                    last.page_data
                };
                for (i, &val) in src.iter().enumerate() {
                    if (last.commit_sub & sub_bit(i)) != 0 {
                        s.disk_data[i] = val;
                    }
                }
                s.commit_pc = CommitPc::Written;
            }
            Action::CommitWriteTransientErr => {
                if self.on(Rule::RetainOnError) {
                    s.pending_dirty = last.pending_dirty | last.commit_sub;
                }
                s.had_transient_err = true;
                s.commit_sub = 0;
                s.commit_pc = CommitPc::Idle;
            }
            Action::FinishCommit => {
                let allow_empty = !self.on(Rule::CheckRevokeOnEmptyCommit) && last.commit_sub == 0;
                let succeeds = !last.revoked || allow_empty;
                if succeeds {
                    s.confirmed_after_revoke |= last.revoked;
                    let any_lost = (0..2).any(|i| {
                        let bit = sub_bit(i);
                        (last.must_be_durable & bit) != 0
                            && last.state_tbl[i] != 2
                            && (last.pending_dirty & bit) == 0
                            && last.disk_data[i] != 2
                    });
                    s.lost_dirty |= any_lost;
                    if last.commit_sub != 0
                        && (!self.on(Rule::CheckBackedOnCommitHandoff)
                            || last.page_backed()
                            || last.all_mapped())
                    {
                        s.tracked_private = true;
                    }
                    s.did_transient_retry |=
                        last.had_transient_err && last.commit_sub != 0 && !last.revoked;
                    s.did_unmap_end_commit |=
                        last.did_unmap_end && last.commit_sub != 0 && !last.revoked;
                } else {
                    s.pending_dirty = last.pending_dirty | last.commit_sub;
                    s.did_revoke_during_commit = true;
                }
                s.commit_sub = 0;
                s.commit_pc = CommitPc::Idle;
            }
            Action::BeginPartialDiscard => {
                s.discard_pc = DiscardPc::Quiesce;
            }
            Action::FinishPartialDiscard => {
                if !last.revoked && last.all_mapped() {
                    s.segfault |= last.pte == Pte::None;
                    s.uaf |= last.pte == Pte::Arena && !last.arena_live;
                    s.pte = Pte::Private;
                    s.page_data[0] = 0;
                    s.disk_data[0] = 0;
                    s.tracked_arena = false;
                    s.tracked_private = true;
                    s.state_tbl[0] = 1;
                    s.pending_dirty &= !SUB1;
                    s.must_be_durable &= !SUB1;
                    s.did_partial_discard |= last.page_data[1] != 0;
                } else if !self.on(Rule::AtomicPartialDiscard) {
                    s.state_tbl[0] = 1;
                }
                s.discard_pc = DiscardPc::Idle;
            }
            Action::BeginReclaim => {
                s.reclaiming = true;
                s.state_tbl = [0, 0];
                s.reclaim_pc = ReclaimPc::Quiesce;
            }
            Action::AbortReclaim => {
                if last.reclaiming && last.tracked_private && !last.revoked {
                    for slot in &mut s.state_tbl {
                        if *slot == 0 {
                            *slot = 1;
                        }
                    }
                }
                s.reclaiming = false;
                s.reclaim_pc = ReclaimPc::Idle;
            }
            Action::FinishReclaim => {
                if !last.revoked && last.reclaiming {
                    if self.on(Rule::SkipDirtyAndPinnedReclaim) && (last.pinned || last.any_dirty())
                    {
                        for slot in &mut s.state_tbl {
                            if *slot == 0 {
                                *slot = 1;
                            }
                        }
                    } else {
                        s.segfault |= last.in_read;
                        s.reclaimed_while_pinned |= last.pinned;
                        s.reclaimed_while_dirty |= last.any_dirty();
                        s.pte = Pte::None;
                        s.page_data = [0, 0];
                        s.tracked_arena = false;
                        s.tracked_private = false;
                        s.state_tbl = [0, 0];
                        s.reclaim_did_once = true;
                    }
                }
                s.reclaiming = false;
                s.reclaim_pc = ReclaimPc::Idle;
            }
            Action::StageUnmapKeep => {
                if self.on(Rule::CowBreakBeforeUnmap) {
                    s.pte = Pte::Private;
                    s.tracked_arena = false;
                    s.tracked_private = true;
                    s.arena_live = false;
                    s.did_cow_write = true;
                } else {
                    s.arena_live = false;
                    s.uaf |= last.pte == Pte::Arena;
                }
            }
            Action::StageUnmapEnd => {
                if last.tracked_arena {
                    if self.on(Rule::CowBreakBeforeUnmap) {
                        s.pte = Pte::Private;
                        s.arena_live = false;
                    } else {
                        s.arena_live = false;
                        s.uaf |= last.pte == Pte::Arena;
                    }
                }
                s.tracked_arena = false;
                s.tracked_private = false;
                s.did_unmap_end = true;
            }
            Action::StageRemap => {
                s.pte = Pte::Arena;
                s.page_data = last.disk_data;
                s.tracked_arena = true;
                s.tracked_private = false;
            }
            Action::FullDiscard => {
                s.segfault |= last.in_read;
                s.pte = Pte::None;
                s.page_data = [0, 0];
                s.disk_data = [0, 0];
                s.state_tbl = [0, 0];
                s.tracked_arena = false;
                s.tracked_private = false;
                s.reclaiming = false;
                s.pending_dirty = 0;
                s.must_be_durable = 0;
            }
            Action::RevokeAll => {
                s.revoked = true;
                s.segfault |= last.in_read;
                if self.on(Rule::ClearStateOnRevoke) {
                    s.state_tbl = [0, 0];
                }
                s.pte = Pte::None;
                s.tracked_arena = false;
                s.tracked_private = false;
                s.reclaiming = false;
                s.pinned = false;
                s.arena_live = false;
                s.uaf |= !last.tracked_arena && last.pte == Pte::Arena;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("NoSegfault", |_, s: &State| s.no_segfault()),
            Property::always("NoUseAfterRevoke", |_, s: &State| s.no_use_after_revoke()),
            Property::always("NoProtNoneVisible", |_, s: &State| s.no_prot_none_visible()),
            Property::always("RevokedStaysClean", |_, s: &State| s.revoked_stays_clean()),
            Property::always("RevokedNeverConfirmsCommit", |_, s: &State| {
                s.revoked_never_confirms_commit()
            }),
            Property::always("ReclaimSafety", |_, s: &State| s.reclaim_safety()),
            Property::always("DurableAfterCommit", |_, s: &State| s.durable_after_commit()),
        ]
    }
}

pub fn run_all(threads: usize) {
    // Intact DaxRevocation.cfg
    let (unique, _) = check_intact(DaxRevocationModel::INTACT, threads);
    assert_eq!(unique, 455_526);

    // Mutations (mutations/No*.cfg)
    check_mutation(
        "NoAtomicPartialDiscard",
        DaxRevocationModel { omit: Some(Rule::AtomicPartialDiscard) },
        "RevokedStaysClean",
        |_, s| s.revoked_stays_clean(),
        threads,
    );
    check_mutation(
        "NoCheckBackedOnCommitHandoff",
        DaxRevocationModel { omit: Some(Rule::CheckBackedOnCommitHandoff) },
        "NoProtNoneVisible",
        |_, s| s.no_prot_none_visible(),
        threads,
    );
    check_mutation(
        "NoCheckRevokeOnEmptyCommit",
        DaxRevocationModel { omit: Some(Rule::CheckRevokeOnEmptyCommit) },
        "RevokedNeverConfirmsCommit",
        |_, s| s.revoked_never_confirms_commit(),
        threads,
    );
    check_mutation(
        "NoCheckRevokeOnFault",
        DaxRevocationModel { omit: Some(Rule::CheckRevokeOnFault) },
        "RevokedStaysClean",
        |_, s| s.revoked_stays_clean(),
        threads,
    );
    check_mutation(
        "NoClearStateOnRevoke",
        DaxRevocationModel { omit: Some(Rule::ClearStateOnRevoke) },
        "NoProtNoneVisible",
        |_, s| s.no_prot_none_visible(),
        threads,
    );
    check_mutation(
        "NoCopyBeforeIpc",
        DaxRevocationModel { omit: Some(Rule::CopyBeforeIpc) },
        "NoSegfault",
        |_, s| s.no_segfault(),
        threads,
    );
    check_mutation(
        "NoCowBreakBeforeUnmap",
        DaxRevocationModel { omit: Some(Rule::CowBreakBeforeUnmap) },
        "NoUseAfterRevoke",
        |_, s| s.no_use_after_revoke(),
        threads,
    );
    check_mutation(
        "NoReadGuardOnProtNone",
        DaxRevocationModel { omit: Some(Rule::ReadGuardOnProtNone) },
        "NoSegfault",
        |_, s| s.no_segfault(),
        threads,
    );
    check_mutation(
        "NoRetainOnError",
        DaxRevocationModel { omit: Some(Rule::RetainOnError) },
        "DurableAfterCommit",
        |_, s| s.durable_after_commit(),
        threads,
    );
    check_mutation(
        "NoSkipDirtyAndPinnedReclaim",
        DaxRevocationModel { omit: Some(Rule::SkipDirtyAndPinnedReclaim) },
        "ReclaimSafety",
        |_, s| s.reclaim_safety(),
        threads,
    );

    // Reachability witnesses (mutations/Reaches*.cfg)
    check_reaches(
        "ReachesCowBreakAndWrite",
        DaxRevocationModel::INTACT,
        "didCowWrite",
        |_, s| s.did_cow_write,
        threads,
    );
    check_reaches(
        "ReachesFaultAndRead",
        DaxRevocationModel::INTACT,
        "didFaultRead",
        |_, s| s.did_fault_read,
        threads,
    );
    check_reaches(
        "ReachesPartialDiscard",
        DaxRevocationModel::INTACT,
        "didPartialDiscard",
        |_, s| s.did_partial_discard,
        threads,
    );
    check_reaches(
        "ReachesReclaimAndRefault",
        DaxRevocationModel::INTACT,
        "didReclaimRefault",
        |_, s| s.did_reclaim_refault,
        threads,
    );
    check_reaches(
        "ReachesRevokeDuringCommit",
        DaxRevocationModel::INTACT,
        "didRevokeDuringCommit",
        |_, s| s.did_revoke_during_commit,
        threads,
    );
    check_reaches(
        "ReachesRevokeDuringFault",
        DaxRevocationModel::INTACT,
        "didRevokeDuringFault",
        |_, s| s.did_revoke_during_fault,
        threads,
    );
    check_reaches(
        "ReachesStageUnmapEndAndCommit",
        DaxRevocationModel::INTACT,
        "didUnmapEndCommit",
        |_, s| s.did_unmap_end_commit,
        threads,
    );
    check_reaches(
        "ReachesTransientRetryCommit",
        DaxRevocationModel::INTACT,
        "didTransientRetry",
        |_, s| s.did_transient_retry,
        threads,
    );
}
