// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/placed-parts/PlacedParts.tla`.

use stateright::{Model, Property};

pub const NUM_PARTS: usize = 2;
pub const NUM_SLABS: usize = 2;
pub const NUM_OFFSETS: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub keep_home: bool,
    pub check_under_lock: bool,
    pub punch_before_publish: bool,
}

impl Rules {
    pub const ALL: Self =
        Self { keep_home: true, check_under_lock: true, punch_before_publish: true };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PlacedPartsModel {
    pub max_evictions: u8,
    pub max_writes: u8,
    pub max_remaps: u8,
    pub rules: Rules,
}

impl PlacedPartsModel {
    pub const DEFAULT: Self =
        Self { max_evictions: 2, max_writes: 2, max_remaps: 2, rules: Rules::ALL };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Pte {
    None,
    Shared(u8),
    Priv { base: Option<u8>, copied: bool, w: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    pub slot: [Option<u8>; NUM_PARTS],
    pub home: [Option<u8>; NUM_PARTS],
    pub pins: [u8; NUM_PARTS],
    pub owner: [Option<u8>; NUM_SLABS],
    pub held: [Option<u8>; NUM_SLABS],
    pub entry: [Option<(u8, u8)>; NUM_OFFSETS],
    pub pte: [Pte; NUM_OFFSETS],
    pub wrote: [u8; NUM_OFFSETS],
    pub look: [Option<u8>; NUM_OFFSETS],
    pub punch: [Option<u8>; NUM_PARTS],
    pub evictions: u8,
    pub writes: u8,
    pub remaps: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    Place { o: u8, p: u8, s: u8 },
    Remap(u8),
    Fill { p: u8, s: u8 },
    Evict(u8),
    PunchLate(u8),
    Fault(u8),
    Install(u8),
    Write(u8),
}

impl State {
    fn punch_slab(&mut self, s: u8) {
        self.held[s as usize] = None;
        for o in 0..NUM_OFFSETS {
            if self.pte[o] == Pte::Shared(s) {
                self.pte[o] = Pte::None;
            }
        }
    }

    pub fn no_stale_install(&self) -> bool {
        (0..NUM_OFFSETS).all(|o| match self.pte[o] {
            Pte::Shared(s) => self.entry[o].is_some_and(|(p, _)| self.held[s as usize] == Some(p)),
            _ => true,
        })
    }

    pub fn no_stale_copy(&self) -> bool {
        (0..NUM_OFFSETS).all(|o| match self.pte[o] {
            Pte::Priv { base, .. } => self.entry[o].is_some_and(|(p, _)| base == Some(p)),
            _ => true,
        })
    }

    pub fn no_lost_write(&self) -> bool {
        (0..NUM_OFFSETS).all(|o| {
            self.wrote[o] == 0 || matches!(self.pte[o], Pte::Priv { w, .. } if w == self.wrote[o])
        })
    }

    pub fn no_copies(&self) -> bool {
        (0..NUM_OFFSETS).all(|o| !matches!(self.pte[o], Pte::Priv { copied: true, .. }))
    }

    pub fn one_owner(&self) -> bool {
        (0..NUM_PARTS).all(|p| {
            (0..NUM_SLABS).all(|s| {
                let s_u8 = s as u8;
                let claimed = self.slot[p] == Some(s_u8) || self.home[p] == Some(s_u8);
                !claimed || self.owner[s] == Some(p as u8)
            })
        })
    }
}

impl Model for PlacedPartsModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State {
            slot: [None; NUM_PARTS],
            home: [None; NUM_PARTS],
            pins: [0; NUM_PARTS],
            owner: [None; NUM_SLABS],
            held: [None; NUM_SLABS],
            entry: [None; NUM_OFFSETS],
            pte: [Pte::None; NUM_OFFSETS],
            wrote: [0; NUM_OFFSETS],
            look: [None; NUM_OFFSETS],
            punch: [None; NUM_PARTS],
            evictions: 0,
            writes: 0,
            remaps: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        // Place(o, p)
        for o in 0..NUM_OFFSETS {
            if state.entry[o].is_none() {
                for p in 0..NUM_PARTS {
                    if let Some(s) = state.slot[p].or(state.home[p]) {
                        actions.push(Action::Place { o: o as u8, p: p as u8, s });
                    } else {
                        for s in 0..NUM_SLABS {
                            if state.owner[s].is_none() {
                                actions.push(Action::Place { o: o as u8, p: p as u8, s: s as u8 });
                            }
                        }
                    }
                }
            }
        }

        // Remap(o), Fault(o), Install(o), Write(o)
        for o in 0..NUM_OFFSETS {
            let o_u8 = o as u8;
            if state.entry[o].is_some() && state.remaps < self.max_remaps && state.look[o].is_none()
            {
                actions.push(Action::Remap(o_u8));
            }
            if let Some((p, _)) = state.entry[o]
                && state.pte[o] == Pte::None
                && state.look[o].is_none()
                && state.slot[p as usize].is_some()
            {
                actions.push(Action::Fault(o_u8));
            }
            if state.look[o].is_some() && state.pte[o] == Pte::None {
                actions.push(Action::Install(o_u8));
            }
            if state.pte[o] != Pte::None && state.writes < self.max_writes {
                actions.push(Action::Write(o_u8));
            }
        }

        // Fill(p), Evict(p), PunchLate(p)
        for p in 0..NUM_PARTS {
            let p_u8 = p as u8;
            if state.slot[p].is_none()
                && (0..NUM_OFFSETS).any(|o| matches!(state.entry[o], Some((ep, _)) if ep == p_u8))
            {
                if let Some(s) = state.home[p] {
                    actions.push(Action::Fill { p: p_u8, s });
                } else {
                    for s in 0..NUM_SLABS {
                        if state.owner[s].is_none() {
                            actions.push(Action::Fill { p: p_u8, s: s as u8 });
                        }
                    }
                }
            }
            if state.slot[p].is_some()
                && state.evictions < self.max_evictions
                && state.punch[p].is_none()
            {
                actions.push(Action::Evict(p_u8));
            }
            if state.punch[p].is_some() {
                actions.push(Action::PunchLate(p_u8));
            }
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::Place { o, p, s: slab } => {
                s.entry[o as usize] = Some((p, slab));
                s.pins[p as usize] += 1;
                if last.slot[p as usize].is_none() && last.home[p as usize].is_none() {
                    s.home[p as usize] = Some(slab);
                    s.owner[slab as usize] = Some(p);
                }
            }
            Action::Remap(o) => {
                let (p, _) = last.entry[o as usize]?;
                s.entry[o as usize] = None;
                s.pte[o as usize] = Pte::None;
                s.wrote[o as usize] = 0;
                s.pins[p as usize] -= 1;
                if last.pins[p as usize] == 1
                    && let Some(hs) = last.home[p as usize]
                    && last.punch[p as usize].is_none()
                {
                    s.owner[hs as usize] = None;
                    s.held[hs as usize] = None;
                    s.home[p as usize] = None;
                }
                s.remaps += 1;
            }
            Action::Fill { p, s: slab } => {
                s.slot[p as usize] = Some(slab);
                s.home[p as usize] = None;
                s.owner[slab as usize] = Some(p);
                s.held[slab as usize] = Some(p);
            }
            Action::Evict(p) => {
                let slab = last.slot[p as usize]?;
                s.slot[p as usize] = None;
                if last.pins[p as usize] > 0 && self.rules.keep_home {
                    s.home[p as usize] = Some(slab);
                    if self.rules.punch_before_publish {
                        s.punch_slab(slab);
                    } else {
                        s.punch[p as usize] = Some(slab);
                    }
                } else {
                    s.owner[slab as usize] = None;
                    s.punch_slab(slab);
                }
                s.evictions += 1;
            }
            Action::PunchLate(p) => {
                let slab = last.punch[p as usize]?;
                s.punch_slab(slab);
                s.punch[p as usize] = None;
            }
            Action::Fault(o) => {
                let (p, entry_s) = last.entry[o as usize]?;
                let slot_s = last.slot[p as usize]?;
                if slot_s == entry_s {
                    if self.rules.check_under_lock {
                        s.pte[o as usize] = Pte::Shared(entry_s);
                    } else {
                        s.look[o as usize] = Some(entry_s);
                    }
                } else {
                    s.pte[o as usize] =
                        Pte::Priv { base: last.held[slot_s as usize], copied: true, w: 0 };
                }
            }
            Action::Install(o) => {
                let slab = last.look[o as usize]?;
                s.pte[o as usize] = Pte::Shared(slab);
                s.look[o as usize] = None;
            }
            Action::Write(o) => {
                let next_w = last.writes + 1;
                s.pte[o as usize] = match last.pte[o as usize] {
                    Pte::Shared(slab) => {
                        Pte::Priv { base: last.held[slab as usize], copied: false, w: next_w }
                    }
                    Pte::Priv { base, copied, .. } => Pte::Priv { base, copied, w: next_w },
                    Pte::None => return None,
                };
                s.wrote[o as usize] = next_w;
                s.writes = next_w;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("NoStaleInstall", |_, s: &State| s.no_stale_install()),
            Property::always("NoStaleCopy", |_, s: &State| s.no_stale_copy()),
            Property::always("NoLostWrite", |_, s: &State| s.no_lost_write()),
            Property::always("NoCopies", |_, s: &State| s.no_copies()),
            Property::always("OneOwner", |_, s: &State| s.one_owner()),
        ]
    }
}

pub fn run_all(threads: usize) {
    use crate::check::{check_intact, check_mutation, check_reaches};

    let (unique, _) = check_intact(PlacedPartsModel::DEFAULT, threads);
    assert_eq!(unique, 5_321);

    check_mutation(
        "placed-parts/NoKeepHome",
        PlacedPartsModel {
            rules: Rules { keep_home: false, ..Rules::ALL },
            ..PlacedPartsModel::DEFAULT
        },
        "NoCopies",
        |_, s| s.no_copies(),
        threads,
    );
    check_mutation(
        "placed-parts/NoCheckUnderLock",
        PlacedPartsModel {
            rules: Rules { check_under_lock: false, ..Rules::ALL },
            ..PlacedPartsModel::DEFAULT
        },
        "NoStaleInstall",
        |_, s| s.no_stale_install(),
        threads,
    );
    check_mutation(
        "placed-parts/NoPunchBeforePublish",
        PlacedPartsModel {
            rules: Rules { punch_before_publish: false, ..Rules::ALL },
            ..PlacedPartsModel::DEFAULT
        },
        "NoStaleInstall",
        |_, s| s.no_stale_install(),
        threads,
    );

    // Reachability witnesses for every rule and major transition in the intact model.
    check_reaches(
        "placed-parts/ReachesSharedFault",
        PlacedPartsModel::DEFAULT,
        "ReachesSharedFault",
        |_, s| {
            (0..NUM_PARTS).any(|p| {
                let p_u8 = p as u8;
                s.pins[p] == 2
                    && s.slot[p].is_some_and(|sl| {
                        s.held[sl as usize] == Some(p_u8)
                            && s.entry == [Some((p_u8, sl)); NUM_OFFSETS]
                            && s.pte == [Pte::Shared(sl); NUM_OFFSETS]
                    })
            })
        },
        threads,
    );
    check_reaches(
        "placed-parts/ReachesKeepHomeAndRefill",
        PlacedPartsModel::DEFAULT,
        "ReachesKeepHomeAndRefill",
        |_, s| {
            s.evictions > 0
                && (0..NUM_PARTS).all(|p| {
                    let p_u8 = p as u8;
                    s.home[p].is_none()
                        && s.slot[p].is_some_and(|sl| {
                            s.held[sl as usize] == Some(p_u8)
                                && (0..NUM_OFFSETS).any(|o| {
                                    s.entry[o] == Some((p_u8, sl)) && s.pte[o] == Pte::Shared(sl)
                                })
                        })
                })
        },
        threads,
    );
    check_reaches(
        "placed-parts/ReachesPrivateSurvivesEvict",
        PlacedPartsModel::DEFAULT,
        "ReachesPrivateSurvivesEvict",
        |_, s| {
            s.evictions > 0
                && (0..NUM_PARTS).any(|p| {
                    let p_u8 = p as u8;
                    s.pins[p] == 2
                        && s.slot[p].is_none()
                        && s.home[p].is_some_and(|sl| {
                            s.owner[sl as usize] == Some(p_u8)
                                && s.held[sl as usize].is_none()
                                && s.entry == [Some((p_u8, sl)); NUM_OFFSETS]
                                && matches!(
                                    s.pte[0],
                                    Pte::Priv { base: Some(bp), copied: false, w }
                                        if bp == p_u8 && w > 0 && s.wrote[0] == w
                                )
                                && s.pte[1] == Pte::None
                        })
                })
        },
        threads,
    );
    check_reaches(
        "placed-parts/ReachesPrivateOverwriteWhileEvicted",
        PlacedPartsModel::DEFAULT,
        "ReachesPrivateOverwriteWhileEvicted",
        |_, s| {
            s.evictions > 0
                && s.writes == 2
                && (0..NUM_OFFSETS).any(|o| {
                    matches!(
                        (s.entry[o], s.pte[o]),
                        (Some((p, sl)), Pte::Priv { base: Some(bp), copied: false, w: 2 })
                            if bp == p
                                && s.wrote[o] == 2
                                && s.slot[p as usize].is_none()
                                && s.home[p as usize] == Some(sl)
                                && s.held[sl as usize].is_none()
                    )
                })
        },
        threads,
    );
    check_reaches(
        "placed-parts/ReachesUnpinnedPresentPart",
        PlacedPartsModel::DEFAULT,
        "ReachesUnpinnedPresentPart",
        |_, s| s.remaps > 0 && (0..NUM_PARTS).any(|p| s.pins[p] == 0 && s.slot[p].is_some()),
        threads,
    );
    check_reaches(
        "placed-parts/ReachesAllSlabsReclaimedAfterEvict",
        PlacedPartsModel::DEFAULT,
        "ReachesAllSlabsReclaimedAfterEvict",
        |_, s| {
            s.evictions > 0
                && s.remaps > 0
                && s.owner == [None; NUM_SLABS]
                && s.slot == [None; NUM_PARTS]
                && s.home == [None; NUM_PARTS]
        },
        threads,
    );
}
