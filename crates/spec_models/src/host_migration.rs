// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/host-migration/HostMigration.tla`.

use stateright::{Model, Property};

use crate::check::{check_intact, check_mutation, check_reaches};

const NUM_CELLS: usize = 2;
const NUM_VMS: u8 = 2;

const CELL1: u8 = 1 << 0;
const CELL2: u8 = 1 << 1;
const ALL_CELLS: u8 = CELL1 | CELL2;

const VM1: u8 = 1 << 0;
const VM2: u8 = 1 << 1;
const VM3: u8 = 1 << 2;
const ALL_VMS: u8 = VM1 | VM2;

const fn cell_bit(c: u8) -> u8 {
    1u8 << c
}

const fn vm_bit(v: u8) -> u8 {
    1u8 << v
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Rule {
    Own,
    Writer,
    Commit,
    Complete,
    Recheck,
    Serial,
    Synced,
    Accepted,
    Installed,
    Bound,
    AllRam,
    Sealed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct HostMigrationModel {
    pub omit: Option<Rule>,
}

impl HostMigrationModel {
    pub const INTACT: Self = Self { omit: None };

    fn on(self, rule: Rule) -> bool {
        self.omit != Some(rule)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Decision {
    Running,
    Quiesced,
    Reserved,
    Accept,
    Abort,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CopyState {
    Missing,
    Stale,
    Current,
}

const EMPTY: [CopyState; NUM_CELLS] = [CopyState::Missing; NUM_CELLS];
const TAIL: [CopyState; NUM_CELLS] = [CopyState::Current; NUM_CELLS];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    pub writer: u8,
    pub recovered: u8,
    pub decision: Decision,
    pub copied: [CopyState; NUM_CELLS],
    pub synced: u8,
    pub installed: u8,
    pub ram: u8,
    pub receipts: u8,
    pub ready: bool,
    pub done: u8,
    pub sealed: bool,
    pub retired: bool,
    pub live: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    PreCopy { cell: u8, state: CopyState },
    Late(u8),
    Quiesce,
    Take,
    Reserve,
    Copy(u8),
    Sync(u8),
    Decide(Decision),
    Restart,
    Install(u8),
    Drain(u8),
    Receipt(u8),
    SecondInstall,
    FinishVm(u8),
    Stop(u8),
    Finish,
    Admit,
}

impl State {
    pub fn continuity(&self) -> bool {
        matches!(self.decision, Decision::Running | Decision::Quiesced)
            || (self.writer == 1 && self.recovered >= 1)
    }

    pub fn durable(&self) -> bool {
        self.decision != Decision::Accept || (self.synced == ALL_CELLS && self.copied == TAIL)
    }

    pub fn exclusive(&self) -> bool {
        self.installed == 0 || self.decision == Decision::Accept
    }

    pub fn independent(&self) -> bool {
        (self.done & !self.ram) == 0
            && ((self.done & VM1) == 0
                || (self.decision == Decision::Accept
                    && self.installed == ALL_CELLS
                    && self.synced == ALL_CELLS
                    && self.copied == TAIL))
            && ((self.done & VM2) == 0 || self.ready)
            && (!self.retired || (self.done == ALL_VMS && self.live == 0))
    }
}

impl Model for HostMigrationModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        (0u8..=2)
            .map(|recovered| State {
                writer: 1,
                recovered,
                decision: Decision::Running,
                copied: EMPTY,
                synced: 0,
                installed: 0,
                ram: 0,
                receipts: 0,
                ready: false,
                done: 0,
                sealed: false,
                retired: false,
                live: ALL_VMS,
            })
            .collect()
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        // Quiesce
        if s.decision == Decision::Running {
            actions.push(Action::Quiesce);
        }

        // Take
        if s.decision == Decision::Quiesced && s.writer == 1 {
            actions.push(Action::Take);
        }

        // Reserve
        if s.decision == Decision::Quiesced
            && (!self.on(Rule::Writer) || s.writer == 1)
            && (!self.on(Rule::Commit) || s.recovered >= 1)
        {
            actions.push(Action::Reserve);
        }

        // Decide
        if s.decision == Decision::Reserved {
            let all_copied = s.copied.iter().all(|&cs| cs != CopyState::Missing);
            let all_present_synced =
                s.copied.iter().enumerate().all(|(c, &cs)| {
                    cs == CopyState::Missing || (s.synced & cell_bit(c as u8)) != 0
                });
            if (!self.on(Rule::Complete) || all_copied)
                && (!self.on(Rule::Synced) || all_present_synced)
            {
                actions.push(Action::Decide(Decision::Accept));
            }
            actions.push(Action::Decide(Decision::Abort));
        }

        // Restart
        actions.push(Action::Restart);

        // SecondInstall
        actions.push(Action::SecondInstall);

        // Finish
        if s.done != 0 && (!self.on(Rule::AllRam) || (s.live == 0 && s.done == ALL_VMS)) {
            actions.push(Action::Finish);
        }

        // Admit
        if !s.sealed {
            actions.push(Action::Admit);
        }

        // Cell actions: PreCopy(c), Copy(c), Sync(c), Late(c), Install(c)
        for (c, &copied) in s.copied.iter().enumerate() {
            let c_u8 = c as u8;
            let bit = cell_bit(c_u8);

            if s.decision == Decision::Running {
                for state in [CopyState::Current, CopyState::Stale, CopyState::Missing] {
                    actions.push(Action::PreCopy { cell: c_u8, state });
                }
            }
            if s.decision == Decision::Reserved && (s.synced & bit) == 0 {
                actions.push(Action::Copy(c_u8));
            }
            if s.decision == Decision::Reserved
                && copied != CopyState::Missing
                && (!self.on(Rule::Recheck) || copied == CopyState::Current)
            {
                actions.push(Action::Sync(c_u8));
            }
            if s.decision == Decision::Reserved && (s.synced & bit) != 0 && !self.on(Rule::Serial) {
                actions.push(Action::Late(c_u8));
            }
            if !self.on(Rule::Accepted) || s.decision == Decision::Accept {
                actions.push(Action::Install(c_u8));
            }
        }

        // VM actions: Drain(v), Receipt(v), FinishVM(v), Stop(v)
        for v in 0..NUM_VMS {
            let bit = vm_bit(v);

            actions.push(Action::Drain(v));

            if !self.on(Rule::Bound) || (s.ram & bit) != 0 {
                actions.push(Action::Receipt(v));
            }

            let has_receipt =
                if self.on(Rule::Own) { (s.receipts & bit) != 0 } else { s.receipts != 0 };
            let installed_ok = !self.on(Rule::Installed)
                || if v == 0 {
                    s.decision == Decision::Accept && s.installed == ALL_CELLS
                } else {
                    s.ready
                };
            if (s.live & bit) != 0 && has_receipt && installed_ok {
                actions.push(Action::FinishVm(v));
            }

            if (s.done & bit) != 0 {
                actions.push(Action::Stop(v));
            }
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::PreCopy { cell, state } => {
                s.copied[cell as usize] = state;
            }
            Action::Late(c) => {
                s.copied[c as usize] = CopyState::Stale;
            }
            Action::Quiesce => {
                s.decision = Decision::Quiesced;
            }
            Action::Take => {
                s.writer = 2;
            }
            Action::Reserve => {
                s.decision = Decision::Reserved;
            }
            Action::Copy(c) => {
                s.copied[c as usize] = CopyState::Current;
            }
            Action::Sync(c) => {
                s.synced |= cell_bit(c);
            }
            Action::Decide(decision) => {
                s.decision = decision;
            }
            Action::Restart => {
                for (c, slot) in s.copied.iter_mut().enumerate() {
                    if (last.synced & cell_bit(c as u8)) == 0 {
                        *slot = CopyState::Missing;
                    }
                }
            }
            Action::Install(c) => {
                s.installed |= cell_bit(c);
            }
            Action::Drain(v) => {
                s.ram |= vm_bit(v);
            }
            Action::Receipt(v) => {
                s.receipts |= vm_bit(v);
            }
            Action::SecondInstall => {
                s.ready = true;
            }
            Action::FinishVm(v) => {
                s.done |= vm_bit(v);
            }
            Action::Stop(v) => {
                s.live &= !vm_bit(v);
            }
            Action::Finish => {
                s.sealed = self.on(Rule::Sealed);
                s.retired = true;
            }
            Action::Admit => {
                s.live |= VM3;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("Continuity", |_, s: &State| s.continuity()),
            Property::always("Durable", |_, s: &State| s.durable()),
            Property::always("Exclusive", |_, s: &State| s.exclusive()),
            Property::always("Independent", |_, s: &State| s.independent()),
        ]
    }
}

pub fn run_all(threads: usize) {
    // Intact HostMigration.cfg
    let (unique, _) = check_intact(HostMigrationModel::INTACT, threads);
    assert_eq!(unique, 7_410);

    // Mutations (mutations/No*.cfg)
    let mutations: &[(&str, Rule, &'static str, fn(&HostMigrationModel, &State) -> bool)] = &[
        ("host-migration/NoAccepted", Rule::Accepted, "Exclusive", |_, s| s.exclusive()),
        ("host-migration/NoAllRAM", Rule::AllRam, "Independent", |_, s| s.independent()),
        ("host-migration/NoBound", Rule::Bound, "Independent", |_, s| s.independent()),
        ("host-migration/NoCommit", Rule::Commit, "Continuity", |_, s| s.continuity()),
        ("host-migration/NoComplete", Rule::Complete, "Durable", |_, s| s.durable()),
        ("host-migration/NoInstalled", Rule::Installed, "Independent", |_, s| s.independent()),
        ("host-migration/NoOwn", Rule::Own, "Independent", |_, s| s.independent()),
        ("host-migration/NoRecheck", Rule::Recheck, "Durable", |_, s| s.durable()),
        ("host-migration/NoSealed", Rule::Sealed, "Independent", |_, s| s.independent()),
        ("host-migration/NoSerial", Rule::Serial, "Durable", |_, s| s.durable()),
        ("host-migration/NoSynced", Rule::Synced, "Durable", |_, s| s.durable()),
        ("host-migration/NoWriter", Rule::Writer, "Continuity", |_, s| s.continuity()),
    ];
    for &(label, rule, prop, pred) in mutations {
        check_mutation(label, HostMigrationModel { omit: Some(rule) }, prop, pred, threads);
    }

    // Reachability witnesses (mutations/Reaches*.cfg)
    let witnesses: &[(&str, &'static str, fn(&HostMigrationModel, &State) -> bool)] = &[
        ("host-migration/ReachesAbort", "ReachesAbort", |_, s| s.decision == Decision::Abort),
        ("host-migration/ReachesAdvance", "ReachesAdvance", |_, s| s.retired && s.recovered == 2),
        ("host-migration/ReachesEarlyRelease", "ReachesEarlyRelease", |_, s| {
            s.done == VM1 && s.live == VM2 && s.ram == VM1 && !s.ready
        }),
        ("host-migration/ReachesOtherRelease", "ReachesOtherRelease", |_, s| {
            s.done == VM2 && s.live == VM1 && s.ram == VM2 && s.decision == Decision::Running
        }),
        ("host-migration/ReachesRetirement", "ReachesRetirement", |_, s| s.retired),
        ("host-migration/ReachesStaleStage", "ReachesStaleStage", |_, s| {
            s.decision == Decision::Reserved
                && s.copied[0] == CopyState::Current
                && s.copied[1] == CopyState::Stale
        }),
        ("host-migration/ReachesTake", "ReachesTake", |_, s| s.writer != 1),
        ("host-migration/ReachesVerifiedPrefix", "ReachesVerifiedPrefix", |_, s| {
            s.decision == Decision::Reserved
                && s.synced == CELL1
                && s.copied[1] == CopyState::Missing
        }),
    ];
    for &(label, name, pred) in witnesses {
        check_reaches(label, HostMigrationModel::INTACT, name, pred, threads);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_migration_model_and_mutations_hold() {
        run_all(crate::check::default_threads());
    }
}
