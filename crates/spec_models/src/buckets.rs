// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/buckets/Buckets.tla`.
//!
//! Covers all 7 intact configs (`Buckets.cfg`, `BucketsDead.cfg`,
//! `BucketsLate.cfg`, `BucketsLive.cfg`, `BucketsLiveVersions.cfg`,
//! `BucketsThree.cfg`, `BucketsVersions.cfg`), all 19 `mutations/No*.cfg`
//! rule-removal mutations, all 5 `mutations/Reaches*.cfg` reachability
//! witnesses, `SYMMETRY ChildPerms` via [`Representative`], and the temporal
//! liveness property `MirrorsEnd` under `FairSpec` (`WF_vars`).

use stateright::{Model, Property, Representative};

use crate::check::{check_intact, check_intact_sym, check_mutation, check_reaches};
use crate::liveness::{Fairness, StateGraph};

pub const MAX_CHILDREN: usize = 3;
pub const MAX_VERSIONS: usize = 2;
pub const MAX_OBJECTS: usize = 2;
pub const MAX_PASSES: usize = 3;
pub const MAX_RESTARTS: u8 = 7;

pub const BUCKET_A: usize = 0;
pub const BUCKET_B: usize = 1;

pub const NO_CHILD: u8 = u8::MAX;
pub const NO_SLOT: u8 = u8::MAX;

/// The 19 rules from `AllRules` in `Buckets.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub forks_refer_first: bool,
    pub forks_recheck: bool,
    pub forks_leave_a: bool,
    pub forks_reread_before_leaving: bool,
    pub mirror_lists_after_mark: bool,
    pub mirror_rereads_before_retiring: bool,
    pub mirror_pins: bool,
    pub mirror_checks: bool,
    pub mirror_resumes_marked: bool,
    pub mirror_holds: bool,
    pub mirror_holds_unmarked: bool,
    pub marker_after_copy: bool,
    pub copies_kept_while_alive: bool,
    pub marker_goes_first: bool,
    pub copy_relists: bool,
    pub releases_own: bool,
    pub marks_own: bool,
    pub copy_checks_dead: bool,
    pub prune_copy_marks: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        forks_refer_first: true,
        forks_recheck: true,
        forks_leave_a: true,
        forks_reread_before_leaving: true,
        mirror_lists_after_mark: true,
        mirror_rereads_before_retiring: true,
        mirror_pins: true,
        mirror_checks: true,
        mirror_resumes_marked: true,
        mirror_holds: true,
        mirror_holds_unmarked: true,
        marker_after_copy: true,
        copies_kept_while_alive: true,
        marker_goes_first: true,
        copy_relists: true,
        releases_own: true,
        marks_own: true,
        copy_checks_dead: true,
        prune_copy_marks: true,
    };
}

/// Action kinds enabled by the `Can` constant in `Buckets.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CanFlags {
    pub cut: bool,
    pub drop: bool,
    pub end: bool,
    pub fork: bool,
    pub delete: bool,
    pub mirror: bool,
    pub collect: bool,
    pub collect_p: bool,
    pub collect_copy: bool,
    pub collect_child: bool,
    pub crash: bool,
    pub again: bool,
    pub fail: bool,
    pub late: bool,
    pub dead: bool,
    pub down: bool,
}

impl CanFlags {
    pub const NONE: Self = Self {
        cut: false,
        drop: false,
        end: false,
        fork: false,
        delete: false,
        mirror: false,
        collect: false,
        collect_p: false,
        collect_copy: false,
        collect_child: false,
        crash: false,
        again: false,
        fail: false,
        late: false,
        dead: false,
        down: false,
    };
}

/// Which invariant set from the `.cfg` files `Model::properties` registers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum InvariantSet {
    /// `Buckets.cfg`, `BucketsThree.cfg`, `BucketsVersions.cfg` (8 invariants).
    Standard,
    /// `BucketsDead.cfg` (all 8 standard invariants + `NoDeadRefKept`, `NoCopyMarksLeft`).
    Dead,
    /// `BucketsLate.cfg` (`TypeOK`, `NothingNeededGone`, `MarkersWhole`, `ReferencesNamed`,
    /// `HoldsMarked`, `MarkedHeld`).
    Late,
    /// `BucketsLive.cfg`, `BucketsLiveVersions.cfg` (`NothingNeededGone`, `MarkersWhole`).
    Live,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct BucketsModel {
    pub num_children: usize,
    pub num_versions: usize,
    pub num_objects: usize,
    /// Bitmask of objects in `FirstParts` (bit `o` corresponds to object `o + 1`).
    pub first_parts: u8,
    pub max_passes: u8,
    pub max_downs: u8,
    pub max_restarts: u8,
    pub can: CanFlags,
    pub rules: Rules,
    pub invariants: InvariantSet,
}

impl BucketsModel {
    /// Matches `specs/buckets/Buckets.cfg`.
    pub const DEFAULT: Self = Self {
        num_children: 2,
        num_versions: 1,
        num_objects: 2,
        first_parts: 0b11,
        max_passes: 3,
        max_downs: 0,
        max_restarts: 1,
        can: CanFlags {
            drop: true,
            end: true,
            fork: true,
            delete: true,
            mirror: true,
            collect: true,
            crash: true,
            again: true,
            fail: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Standard,
    };

    /// Matches `BucketsDead.cfg`.
    pub const DEAD: Self = Self {
        num_children: 1,
        num_versions: 1,
        num_objects: 1,
        first_parts: 0b1,
        max_passes: 3,
        max_downs: 0,
        max_restarts: 1,
        can: CanFlags {
            drop: true,
            end: true,
            fork: true,
            delete: true,
            mirror: true,
            collect: true,
            crash: true,
            late: true,
            dead: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Dead,
    };

    /// Matches `specs/buckets/BucketsLate.cfg`.
    pub const LATE: Self = Self {
        num_children: 2,
        num_versions: 1,
        num_objects: 2,
        first_parts: 0b11,
        max_passes: 1,
        max_downs: 0,
        max_restarts: 1,
        can: CanFlags {
            drop: true,
            end: true,
            delete: true,
            fork: true,
            mirror: true,
            crash: true,
            fail: true,
            late: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Late,
    };

    /// Matches `specs/buckets/BucketsLive.cfg`.
    pub const LIVE: Self = Self {
        num_children: 1,
        num_versions: 1,
        num_objects: 2,
        first_parts: 0b11,
        max_passes: 2,
        max_downs: 2,
        max_restarts: 1,
        can: CanFlags {
            drop: true,
            end: true,
            fork: true,
            delete: true,
            mirror: true,
            collect: true,
            crash: true,
            again: true,
            down: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Live,
    };

    /// Matches `specs/buckets/BucketsLiveVersions.cfg`.
    pub const LIVE_VERSIONS: Self = Self {
        num_children: 1,
        num_versions: 2,
        num_objects: 2,
        first_parts: 0b01,
        max_passes: 2,
        max_downs: 1,
        max_restarts: 0,
        can: CanFlags {
            cut: true,
            drop: true,
            end: true,
            fork: true,
            delete: true,
            mirror: true,
            collect: true,
            down: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Live,
    };

    /// Matches `specs/buckets/BucketsThree.cfg`.
    pub const THREE: Self = Self {
        num_children: 3,
        num_versions: 1,
        num_objects: 1,
        first_parts: 0b1,
        max_passes: 2,
        max_downs: 0,
        max_restarts: 1,
        can: CanFlags {
            drop: true,
            end: true,
            fork: true,
            delete: true,
            mirror: true,
            collect: true,
            again: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Standard,
    };

    /// Matches `specs/buckets/BucketsVersions.cfg` (~364M states in tlx).
    pub const VERSIONS: Self = Self {
        num_children: 2,
        num_versions: 2,
        num_objects: 2,
        first_parts: 0b01,
        max_passes: 2,
        max_downs: 0,
        max_restarts: 1,
        can: CanFlags {
            cut: true,
            drop: true,
            end: true,
            fork: true,
            mirror: true,
            collect: true,
            again: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Standard,
    };

    /// Base 1-version configuration shared by most `mutations/No*.cfg` and
    /// `ReachesChildMade` / `ReachesCopyCollected` / `ReachesMirrorDone`.
    pub const MUTATION_BASE: Self = Self {
        num_children: 2,
        num_versions: 1,
        num_objects: 2,
        first_parts: 0b11,
        max_passes: 3,
        max_downs: 0,
        max_restarts: 1,
        can: CanFlags {
            drop: true,
            end: true,
            fork: true,
            delete: true,
            mirror: true,
            collect: true,
            crash: true,
            again: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Standard,
    };

    /// Base 2-version configuration shared by `NoCopiesKeptWhileAlive`,
    /// `NoMirrorChecks`, and `ReachesSharedMirrors`.
    pub const MUTATION_VERSIONS: Self = Self {
        num_children: 2,
        num_versions: 2,
        num_objects: 2,
        first_parts: 0b01,
        max_passes: 2,
        max_downs: 0,
        max_restarts: 1,
        can: CanFlags {
            cut: true,
            drop: true,
            end: true,
            fork: true,
            mirror: true,
            collect_copy: true,
            again: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Standard,
    };

    /// Base configuration shared by `NoPruneCopyMarks` and `ReachesLiveCopyPruned`.
    pub const MUTATION_PRUNE: Self = Self {
        num_children: 1,
        num_versions: 1,
        num_objects: 1,
        first_parts: 0b1,
        max_passes: 2,
        max_downs: 0,
        max_restarts: 0,
        can: CanFlags {
            fork: true,
            delete: true,
            mirror: true,
            collect: true,
            dead: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
        invariants: InvariantSet::Dead,
    };

    #[inline]
    pub const fn versions_mask(&self) -> u8 {
        (1u8 << self.num_versions) - 1
    }

    #[inline]
    pub const fn objects_mask(&self) -> u8 {
        (1u8 << self.num_objects) - 1
    }

    #[inline]
    fn key_run(&self, state: &State, v: usize) -> u8 {
        if self.rules.releases_own && self.can.late { state.mir[v].run } else { 0 }
    }

    #[inline]
    fn give_up(&self) -> MirPc {
        if self.rules.mirror_holds { MirPc::Unhold } else { MirPc::Unpin }
    }

    #[inline]
    fn resume(&self, state: &State, v: usize) -> MirPc {
        if (state.marker & (1u8 << v)) != 0 && self.rules.mirror_resumes_marked {
            if self.rules.mirror_lists_after_mark { MirPc::List } else { MirPc::Retire }
        } else if self.rules.mirror_checks {
            MirPc::Check
        } else {
            MirPc::Copy
        }
    }

    #[inline]
    fn collects(&self, kind: GcKind) -> bool {
        self.can.collect
            || match kind {
                GcKind::P => self.can.collect_p,
                GcKind::Copy => self.can.collect_copy,
                GcKind::Child => self.can.collect_child,
                GcKind::None => false,
            }
    }

    #[inline]
    fn copy_kept(&self, g: &GcPass) -> bool {
        self.rules.copies_kept_while_alive && (g.alive || g.rs_named != 0)
    }

    #[inline]
    fn going_markers(&self, g: &GcPass) -> u8 {
        if self.rules.copies_kept_while_alive {
            if self.copy_kept(g) { 0 } else { g.ms }
        } else {
            g.ms & !(g.vs | g.rs_named)
        }
    }

    #[inline]
    fn going_parts(&self, state: &State, g: &GcPass) -> u8 {
        if self.rules.copies_kept_while_alive {
            if self.copy_kept(g) { 0 } else { g.os }
        } else {
            g.os & !state.parts_of(g.vs | g.rs_named)
        }
    }

    #[inline]
    fn prunable(g: &GcPass) -> bool {
        g.mk.iter().any(|&m| m != 0) && !g.rs_has_pin
    }

    fn copy_next(&self, state: &State, mut g: GcPass) -> GcPass {
        let gm = self.going_markers(&g);
        let gp = self.going_parts(state, &g);
        let pr = Self::prunable(&g);
        if gm == 0 && gp == 0 && !pr {
            GcPass { missed: g.missed, ..GcPass::IDLE }
        } else {
            g.pc = if gm != 0 && self.rules.mirror_holds {
                GcPc::Unhold
            } else if gm != 0 || gp != 0 {
                GcPc::Unmark
            } else {
                GcPc::Delete
            };
            g
        }
    }

    /// Scans `refs["B"]` for a collector pass over P's copy, returning
    /// `(gone_child, standing_named, standing_has_pin, missed)`.
    fn scan_b(&self, state: &State) -> ([u8; MAX_CHILDREN], u8, bool, bool) {
        let mut gone_child = [0u8; MAX_CHILDREN];
        let mut standing_named = 0u8;
        let mut missed = false;

        for c in 0..self.num_children {
            let mut refs_c = state.refs_b_child[c];
            if self.can.dead {
                let mut standing_c = 0u8;
                let mut gone_c = 0u8;
                while refs_c != 0 {
                    let v = refs_c.trailing_zeros() as u8;
                    refs_c &= refs_c - 1;
                    let vbit = 1u8 << v;
                    let is_gone = (state.marked_b[c] & vbit) != 0
                        || state.rec[c].kind == RecKind::None
                        || state.rec[c].v != v
                        || (self.rules.copy_checks_dead && state.rec[c].deleted);
                    if is_gone {
                        gone_c |= vbit;
                    } else {
                        standing_c |= vbit;
                    }
                }
                gone_child[c] = gone_c;
                standing_named |= standing_c;
                if standing_c != 0 && state.rec[c].kind != RecKind::None && state.rec[c].passed {
                    missed = true;
                }
            } else {
                standing_named |= refs_c;
            }
        }

        let mut standing_has_pin = false;
        for (v, &pins) in state.pins_b[..self.num_versions].iter().enumerate() {
            if pins != 0 {
                standing_named |= 1u8 << v;
                standing_has_pin = true;
            }
        }

        (gone_child, standing_named, standing_has_pin, missed)
    }

    /// Builds the `Fair` (`WF_vars`) clauses from `Buckets.tla` for `FairSpec`:
    /// - `\A c \in Children : WF_vars(ForkStep(c))`
    /// - `\A v \in Versions : WF_vars(MirStep(v))`
    /// - `\A i \in 1..MaxPasses : WF_vars(GcStep(i))`
    /// - `\A b \in Buckets : WF_vars(ComeBack(b))`
    pub fn fairness(&self) -> Fairness<State, Action> {
        let mut f = Fairness::<State, Action>::new();
        for c in 0..self.num_children {
            let c_u8 = c as u8;
            f = f.wf(move |_, act| act.is_fork_step(c_u8));
        }
        for v in 0..self.num_versions {
            let v_u8 = v as u8;
            f = f.wf(move |_, act| act.is_mir_step(v_u8));
        }
        for i in 0..self.max_passes {
            f = f.wf(move |_, act| act.is_gc_step(i));
        }
        f = f.wf(|_, act| matches!(*act, Action::ComeBack(b) if b == BUCKET_A as u8));
        f = f.wf(|_, act| matches!(*act, Action::ComeBack(b) if b == BUCKET_B as u8));
        f
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RecKind {
    None,
    Forking,
    Fork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ChildRec {
    pub kind: RecKind,
    pub v: u8,
    pub deleted: bool,
    pub passed: bool,
}

impl ChildRec {
    pub const NONE: Self = Self { kind: RecKind::None, v: 0, deleted: false, passed: false };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ForkPc {
    None,
    Record,
    Where,
    Refer,
    Check,
    Recheck,
    ReferB,
    Leave,
    Make,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ForkState {
    pub pc: ForkPc,
    pub v: u8,
    /// Bitmask of target buckets (`bit 0` = A, `bit 1` = B); `0` when empty or `None`.
    pub at: u8,
}

impl ForkState {
    pub const NONE: Self = Self { pc: ForkPc::None, v: 0, at: 0 };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MirPc {
    Idle,
    Pin,
    Hold,
    Read,
    Check,
    Copy,
    List,
    Refer,
    Retire,
    Unhold,
    Unpin,
    Done,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MirState {
    pub pc: MirPc,
    /// Bitmask of children (`bit c` = child `c`).
    pub kids: u8,
    /// Bitmask of copied objects.
    pub copied: u8,
    pub run: u8,
    /// Run ID owning the `Copying` marker slot, or `NO_SLOT`.
    pub slot_by: u8,
}

impl MirState {
    pub const IDLE: Self = Self { pc: MirPc::Idle, kids: 0, copied: 0, run: 0, slot_by: NO_SLOT };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GcPc {
    Idle,
    List,
    Unhold,
    Unmark,
    Delete,
    Retire,
    RetireA,
    RetireB,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GcKind {
    None,
    P,
    Copy,
    Child,
}

/// One collector pass (`gc[i]` in `Buckets.tla`).
///
/// Every read of `g.rs` in `Buckets.tla` observes only `Named(g.rs)` (which
/// also determines `g.rs # {}` because every reference names a version) and
/// whether `g.rs` contains any mirror pin (`\E r \in g.rs : r[2] = "mirror"`).
/// Storing `(rs_named, rs_has_pin)` is an exact strong bisimulation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GcPass {
    pub pc: GcPc,
    pub kind: GcKind,
    pub c: u8,
    pub alive: bool,
    pub vs: u8,
    /// `Named(g.rs)` bitmask of versions.
    pub rs_named: u8,
    /// `\E r \in g.rs : r[2] = "mirror"`.
    pub rs_has_pin: bool,
    pub ms: u8,
    pub os: u8,
    /// `g.mk`: per-child bitmask of versions for retired marks listed in B.
    pub mk: [u8; MAX_CHILDREN],
    pub missed: bool,
}

impl GcPass {
    pub const IDLE: Self = Self {
        pc: GcPc::Idle,
        kind: GcKind::None,
        c: NO_CHILD,
        alive: false,
        vs: 0,
        rs_named: 0,
        rs_has_pin: false,
        ms: 0,
        os: 0,
        mk: [0; MAX_CHILDREN],
        missed: false,
    };
}

/// Complete state of `Buckets.tla`.
///
/// Child-indexed fields are placed first so derived `Ord` short-circuits
/// quickly during `SYMMETRY ChildPerms` canonicalization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct State {
    pub rec: [ChildRec; MAX_CHILDREN],
    pub fork: [ForkState; MAX_CHILDREN],
    /// Child references in A: `refs_a_child[c]` has bit `v` set iff `<<v, c>> \in refs["A"]`.
    pub refs_a_child: [u8; MAX_CHILDREN],
    /// Child references in B: `refs_b_child[c]` has bit `v` set iff `<<v, c>> \in refs["B"]`.
    pub refs_b_child: [u8; MAX_CHILDREN],
    /// Retired marks in A: `marked_a[c]` has bit `v` set iff `<<v, c>> \in marked["A"]`.
    pub marked_a: [u8; MAX_CHILDREN],
    /// Retired marks in B: `marked_b[c]` has bit `v` set iff `<<v, c>> \in marked["B"]`.
    pub marked_b: [u8; MAX_CHILDREN],
    /// Late creates in B: `late_create_b[c]` has bit `v` set iff `<<"B", <<v, c>>, "create">> \in late`.
    pub late_create_b: [u8; MAX_CHILDREN],
    /// Mirror holds in A: `holds_a[v]` has bit `r` set iff `Hold(v, r) \in refs["A"]`.
    pub holds_a: [u8; MAX_VERSIONS],
    /// Mirror pins in B: `pins_b[v]` has bit `r` set iff `Pin(v, r) \in refs["B"]`.
    pub pins_b: [u8; MAX_VERSIONS],
    /// `parts[v]`: bitmask of objects in version `v`.
    pub parts: [u8; MAX_VERSIONS],
    /// `mir[v]`: mirror state machine for version `v`.
    pub mir: [MirState; MAX_VERSIONS],
    /// Late marker updates in B: `late_mark[v]` has bit `r` set iff `<<"B", Mark(v, r), "mark">> \in late`.
    pub late_mark: [u8; MAX_VERSIONS],
    /// Late hold deletes in A: `late_del_hold_a[v]` has bit `r` set iff `<<"A", Hold(v, r), "delete">> \in late`.
    pub late_del_hold_a: [u8; MAX_VERSIONS],
    /// Late pin deletes in B: `late_del_pin_b[v]` has bit `r` set iff `<<"B", Pin(v, r), "delete">> \in late`.
    pub late_del_pin_b: [u8; MAX_VERSIONS],
    /// Collector passes `gc[0..max_passes]`.
    pub gc: [GcPass; MAX_PASSES],
    /// `vers`: bitmask of versions named by P's head in A.
    pub vers: u8,
    /// `cut`: bitmask of versions P's writer has cut.
    pub cut: u8,
    /// `ended`: whether P has been deleted.
    pub ended: bool,
    /// `objs[b]`: bitmask of objects present in bucket `b`.
    pub objs: [u8; 2],
    /// `marker`: bitmask of versions whose mirror is marked in B.
    pub marker: u8,
    /// `down`: bitmask of buckets currently down (`bit 0` = A, `bit 1` = B).
    pub down: u8,
    pub passes: u8,
    pub downs: u8,
    pub restarts: u8,
    pub num_children: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    CutVersion(u8),
    DropVersion(u8),
    EndP,
    StartFork { c: u8, v: u8 },
    ForkRecord(u8),
    ForkWhere(u8),
    ForkRefer(u8),
    ForkCheck(u8),
    ForkRecheck(u8),
    ForkReferB(u8),
    ForkLeave(u8),
    ForkMake(u8),
    DeleteChild(u8),
    MirPin(u8),
    MirHold(u8),
    MirRead(u8),
    MirCheck(u8),
    MirCopy { v: u8, o: u8 },
    MirGiveUp(u8),
    MirMark(u8),
    MirList(u8),
    MirRefer(u8),
    MirRetire(u8),
    MirUnhold(u8),
    MirUnpin(u8),
    MirAgain(u8),
    MirFail(u8),
    MirRestart(u8),
    LateCreateB { v: u8, c: u8 },
    LateMark { v: u8, r: u8 },
    LateDelHoldA { v: u8, r: u8 },
    LateDelPinB { v: u8, r: u8 },
    GcStart { kind: GcKind, c: u8 },
    GcList(u8),
    GcUnhold(u8),
    GcReapMarkedPin { v: u8, r: u8 },
    GcReapUnmarkedHold { v: u8, r: u8 },
    GcReapUnmarkedPin { v: u8, r: u8 },
    GcUnmark(u8),
    GcDelete(u8),
    GcRetire { i: u8, b: u8 },
    GcRetired(u8),
    GcRetireA(u8),
    GcRetireB(u8),
    GoDown(u8),
    ComeBack(u8),
}

impl Action {
    /// Matches `ForkStep(c)` in `Buckets.tla`.
    #[inline]
    pub fn is_fork_step(&self, c: u8) -> bool {
        matches!(
            *self,
            Action::ForkRecord(x)
                | Action::ForkWhere(x)
                | Action::ForkRefer(x)
                | Action::ForkCheck(x)
                | Action::ForkRecheck(x)
                | Action::ForkReferB(x)
                | Action::ForkLeave(x)
                | Action::ForkMake(x)
                if x == c
        )
    }

    /// Matches `MirStep(v)` in `Buckets.tla`.
    #[inline]
    pub fn is_mir_step(&self, v: u8) -> bool {
        matches!(
            *self,
            Action::MirPin(x)
                | Action::MirHold(x)
                | Action::MirRead(x)
                | Action::MirCheck(x)
                | Action::MirGiveUp(x)
                | Action::MirMark(x)
                | Action::MirList(x)
                | Action::MirRefer(x)
                | Action::MirRetire(x)
                | Action::MirUnhold(x)
                | Action::MirUnpin(x)
                | Action::MirCopy { v: x, .. }
                if x == v
        )
    }

    /// Matches `GcStep(i)` in `Buckets.tla`.
    #[inline]
    pub fn is_gc_step(&self, i: u8) -> bool {
        matches!(
            *self,
            Action::GcList(x)
                | Action::GcUnhold(x)
                | Action::GcUnmark(x)
                | Action::GcDelete(x)
                | Action::GcRetired(x)
                | Action::GcRetire { i: x, .. }
                | Action::GcRetireA(x)
                | Action::GcRetireB(x)
                if x == i
        )
    }
}

#[inline]
fn permute_child_mask(mask: u8, perm: [u8; MAX_CHILDREN]) -> u8 {
    let mut out = 0u8;
    for (c, &nc) in perm.iter().enumerate() {
        if (mask & (1u8 << c)) != 0 {
            out |= 1u8 << nc;
        }
    }
    out
}

impl State {
    #[inline]
    pub fn up(&self, b: usize) -> bool {
        (self.down & (1u8 << b)) == 0
    }

    #[inline]
    pub fn parts_of(&self, ver_mask: u8) -> u8 {
        let mut out = 0u8;
        for (v, &p) in self.parts.iter().enumerate() {
            if (ver_mask & (1u8 << v)) != 0 {
                out |= p;
            }
        }
        out
    }

    #[inline]
    pub fn last_cut(&self) -> usize {
        debug_assert!(self.cut != 0);
        7 - self.cut.leading_zeros() as usize
    }

    #[inline]
    pub fn writing(&self) -> u8 {
        if self.ended { 0 } else { self.parts[self.last_cut()] }
    }

    #[inline]
    pub fn fresh(&self, objects_mask: u8) -> u8 {
        objects_mask & !self.parts_of(self.cut)
    }

    #[inline]
    pub fn src(&self, v: usize) -> usize {
        if (self.marker & (1u8 << v)) != 0 { BUCKET_B } else { BUCKET_A }
    }

    #[inline]
    pub fn live(&self, c: usize) -> bool {
        self.rec[c].kind == RecKind::Fork && !self.rec[c].deleted
    }

    #[inline]
    pub fn referring_in_a(&self, v: usize, num_children: usize) -> u8 {
        let vbit = 1u8 << v;
        let mut out = 0u8;
        for (c, &refs_c) in self.refs_a_child[..num_children].iter().enumerate() {
            if (refs_c & vbit) != 0 {
                out |= 1u8 << c;
            }
        }
        out
    }

    #[inline]
    pub fn named_refs_a(&self, num_children: usize, num_versions: usize) -> u8 {
        let mut out = 0u8;
        for &refs_c in &self.refs_a_child[..num_children] {
            out |= refs_c;
        }
        for (v, &hs) in self.holds_a[..num_versions].iter().enumerate() {
            if hs != 0 {
                out |= 1u8 << v;
            }
        }
        out
    }

    #[inline]
    fn mir_anew(&mut self, v: usize, run: u8, late: bool) {
        self.mir[v].pc = MirPc::Pin;
        self.mir[v].kids = 0;
        self.mir[v].copied = 0;
        self.mir[v].run = if late { run } else { 0 };
        // `slot_by` is intentionally preserved (matches `MirAnew` in `Buckets.tla`).
    }

    /// Applies child bijection `c -> perm[c]` to every child-indexed field and
    /// child-valued reference in the state (`SYMMETRY ChildPerms`).
    #[inline]
    fn permute(&self, perm: [u8; MAX_CHILDREN]) -> Self {
        let mut out = *self;
        for (c, &nc_u8) in perm.iter().enumerate() {
            let nc = nc_u8 as usize;
            out.rec[nc] = self.rec[c];
            out.fork[nc] = self.fork[c];
            out.refs_a_child[nc] = self.refs_a_child[c];
            out.refs_b_child[nc] = self.refs_b_child[c];
            out.marked_a[nc] = self.marked_a[c];
            out.marked_b[nc] = self.marked_b[c];
            out.late_create_b[nc] = self.late_create_b[c];
        }
        for (dst, src) in out.mir.iter_mut().zip(self.mir.iter()) {
            dst.kids = permute_child_mask(src.kids, perm);
        }
        for (dst, src) in out.gc.iter_mut().zip(self.gc.iter()) {
            if src.c != NO_CHILD {
                dst.c = perm[src.c as usize];
            }
            for (c, &nc_u8) in perm.iter().enumerate() {
                dst.mk[nc_u8 as usize] = src.mk[c];
            }
        }
        out
    }

    // ---- Invariants ----

    /// `TypeOK` invariant from `Buckets.tla`.
    pub fn type_ok(&self, model: &BucketsModel) -> bool {
        let vmask = model.versions_mask();
        let omask = model.objects_mask();
        if (self.vers & !self.cut) != 0 || (self.cut & !vmask) != 0 {
            return false;
        }
        for (v, &p) in self.parts[..model.num_versions].iter().enumerate() {
            let in_cut = (self.cut & (1u8 << v)) != 0;
            if (p & !omask) != 0 || (p == 0) != !in_cut {
                return false;
            }
        }
        if self.ended && self.vers != 0 {
            return false;
        }
        if (self.objs[BUCKET_A] & !omask) != 0 || (self.objs[BUCKET_B] & !omask) != 0 {
            return false;
        }
        if (self.marker & !self.cut) != 0 || (self.down & !0b11) != 0 {
            return false;
        }
        true
    }

    /// `NothingNeededGone` invariant from `Buckets.tla`.
    pub fn nothing_needed_gone(&self, model: &BucketsModel) -> bool {
        for c in 0..model.num_children {
            if self.live(c) {
                let v = self.rec[c].v as usize;
                let src = self.src(v);
                if (self.parts[v] & !self.objs[src]) != 0 {
                    return false;
                }
            }
        }
        ((self.parts_of(self.vers) | self.writing()) & !self.objs[BUCKET_A]) == 0
    }

    /// `MarkersWhole` invariant from `Buckets.tla`.
    pub fn markers_whole(&self, model: &BucketsModel) -> bool {
        for (v, &p) in self.parts[..model.num_versions].iter().enumerate() {
            if (self.marker & (1u8 << v)) != 0 && (p & !self.objs[BUCKET_B]) != 0 {
                return false;
            }
        }
        true
    }

    /// `ReferencesNamed` invariant from `Buckets.tla`.
    pub fn references_named(&self, model: &BucketsModel) -> bool {
        for c in 0..model.num_children {
            let child_refs = self.refs_a_child[c] | self.refs_b_child[c];
            if child_refs != 0
                && (self.rec[c].kind == RecKind::None || child_refs != (1u8 << self.rec[c].v))
            {
                return false;
            }
        }
        true
    }

    /// `ChildrenReferred` invariant from `Buckets.tla`.
    pub fn children_referred(&self, model: &BucketsModel) -> bool {
        for c in 0..model.num_children {
            if self.live(c) {
                let vbit = 1u8 << self.rec[c].v;
                if ((self.refs_a_child[c] | self.refs_b_child[c]) & vbit) == 0 {
                    return false;
                }
            }
        }
        true
    }

    /// `MirroredChildrenOnB` invariant from `Buckets.tla`.
    pub fn mirrored_children_on_b(&self, model: &BucketsModel) -> bool {
        for c in 0..model.num_children {
            if self.live(c) {
                let v = self.rec[c].v as usize;
                let vbit = 1u8 << v;
                if (self.marker & vbit) != 0 && self.mir[v].pc == MirPc::Done {
                    if (self.refs_b_child[c] & vbit) == 0 {
                        return false;
                    }
                    if (self.vers & vbit) != 0 && (self.refs_a_child[c] & vbit) != 0 {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// `HoldsMarked` invariant from `Buckets.tla`.
    pub fn holds_marked(&self, model: &BucketsModel) -> bool {
        for v in 0..model.num_versions {
            let mut hs = self.holds_a[v];
            if hs == 0 || (self.marker & (1u8 << v)) != 0 {
                continue;
            }
            let active = !matches!(self.mir[v].pc, MirPc::Idle | MirPc::Done);
            let krun = model.key_run(self, v);
            while hs != 0 {
                let r = hs.trailing_zeros() as u8;
                hs &= hs - 1;
                let kept_by_run = active && krun == r;
                let kept_by_pin = (self.pins_b[v] & (1u8 << r)) != 0;
                if !kept_by_run && !kept_by_pin {
                    return false;
                }
            }
        }
        true
    }

    /// `MarkedHeld` invariant from `Buckets.tla`.
    pub fn marked_held(&self, model: &BucketsModel) -> bool {
        for v in 0..model.num_versions {
            let vbit = 1u8 << v;
            if (self.marker & vbit) == 0 {
                continue;
            }
            if self.holds_a[v] != 0 {
                continue;
            }
            let unmarking = (0..model.max_passes as usize).any(|i| {
                self.gc[i].pc == GcPc::Unmark && (model.going_markers(&self.gc[i]) & vbit) != 0
            });
            if !unmarking {
                return false;
            }
        }
        true
    }

    /// `NoCopyMarksLeft` invariant from `Buckets.tla`.
    pub fn no_copy_marks_left(&self, model: &BucketsModel) -> bool {
        (0..model.max_passes as usize).all(|i| {
            self.gc[i].pc != GcPc::Idle
                || self.gc[i].mk[..model.num_children].iter().all(|&m| m == 0)
        })
    }

    /// `NoDeadRefKept` invariant from `Buckets.tla`.
    pub fn no_dead_ref_kept(&self, model: &BucketsModel) -> bool {
        (0..model.max_passes as usize).all(|i| !self.gc[i].missed)
    }

    // ---- Reachability witness predicates (negations of `No*` in `Buckets.tla`) ----

    /// Negation of `NoChildMade`: `\E c \in Children : Live(c)`.
    pub fn reaches_child_made(&self, model: &BucketsModel) -> bool {
        (0..model.num_children).any(|c| self.live(c))
    }

    /// Negation of `NoMirrorDoneWithChild`.
    pub fn reaches_mirror_done_with_child(&self, model: &BucketsModel) -> bool {
        (0..model.num_children).any(|c| {
            self.live(c)
                && (self.marker & (1u8 << self.rec[c].v)) != 0
                && self.mir[self.rec[c].v as usize].pc == MirPc::Done
        })
    }

    /// Negation of `NoCopyCollected`.
    pub fn reaches_copy_collected(&self, model: &BucketsModel) -> bool {
        (0..model.num_versions).any(|v| {
            self.mir[v].pc == MirPc::Done
                && self.mir[v].copied == self.parts[v]
                && (self.marker & (1u8 << v)) == 0
                && self.parts[v] != 0
                && (self.parts[v] & self.objs[BUCKET_B]) == 0
        })
    }

    /// Negation of `NoLiveCopyPruned`.
    pub fn reaches_live_copy_pruned(&self, model: &BucketsModel) -> bool {
        !self.ended
            && self.marker != 0
            && self.marked_b[..model.num_children].iter().all(|&m| m == 0)
            && (0..model.num_children)
                .any(|c| self.rec[c].kind != RecKind::None && self.rec[c].passed)
    }

    /// Negation of `NoSharedMirrors`.
    pub fn reaches_shared_mirrors(&self, model: &BucketsModel) -> bool {
        for v in 0..model.num_versions {
            if (self.marker & (1u8 << v)) == 0 {
                continue;
            }
            for w in (v + 1)..model.num_versions {
                if (self.marker & (1u8 << w)) != 0 && (self.parts[v] & self.parts[w]) != 0 {
                    return true;
                }
            }
        }
        false
    }
}

impl Representative for State {
    fn representative(&self) -> Self {
        match self.num_children {
            2 => {
                let cand = self.permute([1, 0, 2]);
                if cand < *self { cand } else { *self }
            }
            3 => {
                const PERMS: [[u8; MAX_CHILDREN]; 5] =
                    [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
                let mut best = *self;
                for perm in PERMS {
                    let cand = self.permute(perm);
                    if cand < best {
                        best = cand;
                    }
                }
                best
            }
            _ => *self,
        }
    }
}

impl Model for BucketsModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        assert!(
            (1..=MAX_CHILDREN).contains(&self.num_children),
            "num_children must be in 1..={MAX_CHILDREN}"
        );
        assert!(
            (1..=MAX_VERSIONS).contains(&self.num_versions),
            "num_versions must be in 1..={MAX_VERSIONS}"
        );
        assert!(
            (1..=MAX_OBJECTS).contains(&self.num_objects),
            "num_objects must be in 1..={MAX_OBJECTS}"
        );
        assert!(
            self.first_parts != 0 && (self.first_parts & !self.objects_mask()) == 0,
            "first_parts must be a non-empty subset of Objects"
        );
        assert!(self.max_passes as usize <= MAX_PASSES, "max_passes must be <= {MAX_PASSES}");
        assert!(self.max_restarts <= MAX_RESTARTS, "max_restarts must be <= {MAX_RESTARTS}");

        let mut parts = [0u8; MAX_VERSIONS];
        parts[0] = self.first_parts;

        vec![State {
            rec: [ChildRec::NONE; MAX_CHILDREN],
            fork: [ForkState::NONE; MAX_CHILDREN],
            refs_a_child: [0; MAX_CHILDREN],
            refs_b_child: [0; MAX_CHILDREN],
            marked_a: [0; MAX_CHILDREN],
            marked_b: [0; MAX_CHILDREN],
            late_create_b: [0; MAX_CHILDREN],
            holds_a: [0; MAX_VERSIONS],
            pins_b: [0; MAX_VERSIONS],
            parts,
            mir: [MirState::IDLE; MAX_VERSIONS],
            late_mark: [0; MAX_VERSIONS],
            late_del_hold_a: [0; MAX_VERSIONS],
            late_del_pin_b: [0; MAX_VERSIONS],
            gc: [GcPass::IDLE; MAX_PASSES],
            vers: 1,
            cut: 1,
            ended: false,
            objs: [self.first_parts, 0],
            marker: 0,
            down: 0,
            passes: 0,
            downs: 0,
            restarts: 0,
            num_children: self.num_children as u8,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        let up_a = s.up(BUCKET_A);
        let up_b = s.up(BUCKET_B);

        // ---- P's writer ----
        if self.can.cut && !s.ended && up_a && s.cut != self.versions_mask() {
            let avail = s.writing() | s.fresh(self.objects_mask());
            let mut sub = avail;
            while sub != 0 {
                actions.push(Action::CutVersion(sub));
                sub = (sub - 1) & avail;
            }
        }
        if self.can.end && !s.ended && up_a {
            actions.push(Action::EndP);
        }

        // ---- Per-version actions (DropVersion, MirStep, MirRestart, MirAgain, MirFail, GcReap*) ----
        for v in 0..self.num_versions {
            let v_u8 = v as u8;
            let vbit = 1u8 << v;

            if self.can.drop && up_a && (s.vers & vbit) != 0 {
                actions.push(Action::DropVersion(v_u8));
            }

            let m = &s.mir[v];
            match m.pc {
                MirPc::Idle => {}
                MirPc::Pin => {
                    if up_b && (self.rules.mirror_lists_after_mark || up_a) {
                        actions.push(Action::MirPin(v_u8));
                    }
                }
                MirPc::Hold => {
                    if up_a {
                        actions.push(Action::MirHold(v_u8));
                    }
                }
                MirPc::Read => {
                    if up_b {
                        actions.push(Action::MirRead(v_u8));
                    }
                }
                MirPc::Check => {
                    if up_a {
                        actions.push(Action::MirCheck(v_u8));
                    }
                }
                MirPc::Copy => {
                    if up_b {
                        let rem = s.parts[v] & !m.copied;
                        let mut bits = rem;
                        while bits != 0 {
                            let o = bits.trailing_zeros() as u8;
                            bits &= bits - 1;
                            let obit = 1u8 << o;
                            if (s.objs[BUCKET_B] & obit) != 0
                                || (up_a && (s.objs[BUCKET_A] & obit) != 0)
                            {
                                actions.push(Action::MirCopy { v: v_u8, o });
                            }
                        }
                        if up_a && (rem & !(s.objs[BUCKET_B] | s.objs[BUCKET_A])) != 0 {
                            actions.push(Action::MirGiveUp(v_u8));
                        }
                        if (!self.rules.marker_after_copy || m.copied == s.parts[v])
                            && (!(self.can.late && self.rules.marks_own) || m.slot_by == m.run)
                        {
                            actions.push(Action::MirMark(v_u8));
                        }
                    }
                }
                MirPc::List => {
                    if up_a && (self.can.dead || up_b) {
                        actions.push(Action::MirList(v_u8));
                    }
                }
                MirPc::Refer => {
                    if self.can.dead && up_b {
                        actions.push(Action::MirRefer(v_u8));
                    }
                }
                MirPc::Retire => {
                    if up_a {
                        actions.push(Action::MirRetire(v_u8));
                    }
                }
                MirPc::Unhold => {
                    if up_a {
                        actions.push(Action::MirUnhold(v_u8));
                    }
                }
                MirPc::Unpin => {
                    if up_b {
                        actions.push(Action::MirUnpin(v_u8));
                    }
                }
                MirPc::Done => {
                    if self.can.again && s.restarts < self.max_restarts {
                        actions.push(Action::MirAgain(v_u8));
                    }
                }
            }

            if self.can.fail && matches!(m.pc, MirPc::Hold | MirPc::Check | MirPc::Copy) {
                actions.push(Action::MirFail(v_u8));
            }
            if self.can.crash
                && s.restarts < self.max_restarts
                && !matches!(m.pc, MirPc::Idle | MirPc::Pin | MirPc::Done)
            {
                actions.push(Action::MirRestart(v_u8));
            }

            // GcReapMarkedPin, GcReapUnmarkedHold, GcReapUnmarkedPin
            if self.can.late
                && self.rules.releases_own
                && self.collects(GcKind::Copy)
                && s.pins_b[v] != 0
            {
                let v_marked = (s.marker & vbit) != 0;
                let inactive = matches!(m.pc, MirPc::Idle | MirPc::Done);
                let krun = self.key_run(s, v);
                for r in 0..=self.max_restarts {
                    let rbit = 1u8 << r;
                    if (s.pins_b[v] & rbit) == 0 {
                        continue;
                    }
                    if !inactive && krun == r {
                        continue;
                    }
                    if v_marked {
                        if up_b {
                            actions.push(Action::GcReapMarkedPin { v: v_u8, r });
                        }
                    } else if !self.rules.marks_own || m.slot_by != r {
                        if (s.holds_a[v] & rbit) != 0 {
                            if up_a {
                                actions.push(Action::GcReapUnmarkedHold { v: v_u8, r });
                            }
                        } else if up_b {
                            actions.push(Action::GcReapUnmarkedPin { v: v_u8, r });
                        }
                    }
                }
            }

            // LateLand for version-indexed late requests
            if up_b {
                let mut lm = s.late_mark[v];
                while lm != 0 {
                    let r = lm.trailing_zeros() as u8;
                    lm &= lm - 1;
                    actions.push(Action::LateMark { v: v_u8, r });
                }
                let mut lp = s.late_del_pin_b[v];
                while lp != 0 {
                    let r = lp.trailing_zeros() as u8;
                    lp &= lp - 1;
                    actions.push(Action::LateDelPinB { v: v_u8, r });
                }
            }
            if up_a {
                let mut lh = s.late_del_hold_a[v];
                while lh != 0 {
                    let r = lh.trailing_zeros() as u8;
                    lh &= lh - 1;
                    actions.push(Action::LateDelHoldA { v: v_u8, r });
                }
            }
        }

        // ---- Per-child actions (StartFork, ForkStep, DeleteChild, GcStart("child", c), LateCreateB) ----
        for c in 0..self.num_children {
            let c_u8 = c as u8;

            if up_b {
                let mut lc = s.late_create_b[c];
                while lc != 0 {
                    let v = lc.trailing_zeros() as u8;
                    lc &= lc - 1;
                    actions.push(Action::LateCreateB { v, c: c_u8 });
                }
            }

            if self.can.fork
                && s.rec[c].kind == RecKind::None
                && s.fork[c].pc == ForkPc::None
                && up_a
            {
                for v in 0..self.num_versions {
                    if (s.vers & (1u8 << v)) != 0 {
                        actions.push(Action::StartFork { c: c_u8, v: v as u8 });
                    }
                }
            }

            match s.fork[c].pc {
                ForkPc::None => {}
                ForkPc::Record => {
                    if up_b {
                        actions.push(Action::ForkRecord(c_u8));
                    }
                }
                ForkPc::Where => {
                    if up_b {
                        actions.push(Action::ForkWhere(c_u8));
                    }
                }
                ForkPc::Refer => {
                    if (s.fork[c].at & s.down) == 0 {
                        actions.push(Action::ForkRefer(c_u8));
                    }
                }
                ForkPc::Check => {
                    if up_a {
                        actions.push(Action::ForkCheck(c_u8));
                    }
                }
                ForkPc::Recheck => {
                    if up_b {
                        actions.push(Action::ForkRecheck(c_u8));
                    }
                }
                ForkPc::ReferB => {
                    if up_b {
                        actions.push(Action::ForkReferB(c_u8));
                    }
                }
                ForkPc::Leave => {
                    if up_a {
                        actions.push(Action::ForkLeave(c_u8));
                    }
                }
                ForkPc::Make => {
                    if up_b {
                        actions.push(Action::ForkMake(c_u8));
                    }
                }
            }

            if self.can.delete && up_b {
                let can_del = if self.can.dead {
                    s.rec[c].kind != RecKind::None && !s.rec[c].deleted
                } else {
                    s.live(c)
                };
                if can_del {
                    actions.push(Action::DeleteChild(c_u8));
                }
            }

            if self.collects(GcKind::Child)
                && s.passes < self.max_passes
                && up_b
                && s.rec[c].kind != RecKind::None
                && s.rec[c].deleted
            {
                let allowed = !self.can.dead
                    || (!s.rec[c].passed
                        && !(0..self.max_passes as usize)
                            .any(|j| s.gc[j].kind == GcKind::Child && s.gc[j].c == c_u8));
                if allowed {
                    actions.push(Action::GcStart { kind: GcKind::Child, c: c_u8 });
                }
            }
        }

        // ---- Collector starts for P and copy ----
        if s.passes < self.max_passes {
            if self.collects(GcKind::P) && up_a {
                actions.push(Action::GcStart { kind: GcKind::P, c: NO_CHILD });
            }
            let copy_up = if self.rules.copy_relists { up_a } else { up_b };
            if self.collects(GcKind::Copy) && copy_up {
                actions.push(Action::GcStart { kind: GcKind::Copy, c: NO_CHILD });
            }
        }

        // ---- Collector steps for active passes ----
        for i in 0..self.max_passes as usize {
            let i_u8 = i as u8;
            let g = &s.gc[i];
            match g.pc {
                GcPc::Idle => {}
                GcPc::List => {
                    let b = if g.kind == GcKind::P
                        || (g.kind == GcKind::Copy && !self.rules.copy_relists)
                    {
                        BUCKET_A
                    } else {
                        BUCKET_B
                    };
                    if s.up(b) {
                        actions.push(Action::GcList(i_u8));
                    }
                }
                GcPc::Unhold => {
                    if up_a {
                        actions.push(Action::GcUnhold(i_u8));
                    }
                }
                GcPc::Unmark => {
                    if up_b {
                        actions.push(Action::GcUnmark(i_u8));
                    }
                }
                GcPc::Delete => {
                    let b = if g.kind == GcKind::P { BUCKET_A } else { BUCKET_B };
                    if s.up(b) {
                        actions.push(Action::GcDelete(i_u8));
                    }
                }
                GcPc::Retire => {
                    if !self.can.dead {
                        let c = g.c as usize;
                        if !g.alive {
                            if up_a && s.refs_a_child[c] != 0 {
                                actions.push(Action::GcRetire { i: i_u8, b: BUCKET_A as u8 });
                            }
                            if up_b && s.refs_b_child[c] != 0 {
                                actions.push(Action::GcRetire { i: i_u8, b: BUCKET_B as u8 });
                            }
                        }
                        if g.alive || (s.refs_a_child[c] == 0 && s.refs_b_child[c] == 0) {
                            actions.push(Action::GcRetired(i_u8));
                        }
                    }
                }
                GcPc::RetireA => {
                    if self.can.dead && up_a {
                        actions.push(Action::GcRetireA(i_u8));
                    }
                }
                GcPc::RetireB => {
                    if self.can.dead && up_b {
                        actions.push(Action::GcRetireB(i_u8));
                    }
                }
            }
        }

        // ---- Buckets going down and coming back ----
        for b in [BUCKET_A, BUCKET_B] {
            let b_u8 = b as u8;
            if s.up(b) {
                if self.can.down && s.downs < self.max_downs {
                    actions.push(Action::GoDown(b_u8));
                }
            } else {
                actions.push(Action::ComeBack(b_u8));
            }
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::CutVersion(s_mask) => {
                let v = (self.versions_mask() & !last.cut).trailing_zeros() as usize;
                s.vers |= 1u8 << v;
                s.cut |= 1u8 << v;
                s.parts[v] = s_mask;
                s.objs[BUCKET_A] |= s_mask;
            }
            Action::DropVersion(v) => {
                s.vers &= !(1u8 << v);
            }
            Action::EndP => {
                s.ended = true;
                s.vers = 0;
            }
            Action::StartFork { c, v } => {
                let c = c as usize;
                let v_idx = v as usize;
                s.fork[c] = ForkState { pc: ForkPc::Record, v, at: 0 };
                if self.can.mirror && last.mir[v_idx].pc == MirPc::Idle {
                    s.mir[v_idx].pc = MirPc::Pin;
                }
            }
            Action::ForkRecord(c) => {
                let c = c as usize;
                let q = last.fork[c];
                s.rec[c] =
                    ChildRec { kind: RecKind::Forking, v: q.v, deleted: false, passed: false };
                s.fork[c].pc =
                    if self.rules.forks_refer_first { ForkPc::Where } else { ForkPc::Check };
            }
            Action::ForkWhere(c) => {
                let c = c as usize;
                let q = last.fork[c];
                s.fork[c].pc = ForkPc::Refer;
                s.fork[c].at = if (last.marker & (1u8 << q.v)) != 0 {
                    1u8 << BUCKET_B
                } else {
                    1u8 << BUCKET_A
                };
            }
            Action::ForkRefer(c) => {
                let c = c as usize;
                let q = last.fork[c];
                if (q.at & (1u8 << BUCKET_A)) != 0 {
                    s.refs_a_child[c] |= 1u8 << q.v;
                }
                if (q.at & (1u8 << BUCKET_B)) != 0 {
                    s.refs_b_child[c] |= 1u8 << q.v;
                }
                s.fork[c].pc =
                    if self.rules.forks_refer_first { ForkPc::Check } else { ForkPc::Make };
            }
            Action::ForkCheck(c) => {
                let c = c as usize;
                let q = last.fork[c];
                if (last.vers & (1u8 << q.v)) == 0 {
                    s.rec[c].deleted = true;
                    s.fork[c] = ForkState::NONE;
                } else {
                    s.fork[c].pc = if !self.rules.forks_refer_first {
                        ForkPc::Where
                    } else if self.rules.forks_recheck && q.at == (1u8 << BUCKET_A) {
                        ForkPc::Recheck
                    } else {
                        ForkPc::Make
                    };
                }
            }
            Action::ForkRecheck(c) => {
                let c = c as usize;
                let q = last.fork[c];
                s.fork[c].pc =
                    if (last.marker & (1u8 << q.v)) != 0 { ForkPc::ReferB } else { ForkPc::Make };
            }
            Action::ForkReferB(c) => {
                let c = c as usize;
                let q = last.fork[c];
                s.refs_b_child[c] |= 1u8 << q.v;
                s.fork[c].pc = if self.rules.forks_leave_a { ForkPc::Leave } else { ForkPc::Make };
            }
            Action::ForkLeave(c) => {
                let c = c as usize;
                let q = last.fork[c];
                if !self.rules.forks_reread_before_leaving || (last.vers & (1u8 << q.v)) != 0 {
                    s.refs_a_child[c] &= !(1u8 << q.v);
                }
                s.fork[c].pc = ForkPc::Make;
            }
            Action::ForkMake(c) => {
                let c = c as usize;
                if !last.rec[c].deleted {
                    s.rec[c].kind = RecKind::Fork;
                }
                s.fork[c] = ForkState::NONE;
            }
            Action::DeleteChild(c) => {
                s.rec[c as usize].deleted = true;
            }
            Action::MirPin(v) => {
                let v = v as usize;
                let vbit = 1u8 << v;
                let early = if self.rules.mirror_lists_after_mark {
                    0
                } else {
                    last.referring_in_a(v, self.num_children)
                };
                if self.rules.mirror_pins {
                    s.pins_b[v] |= 1u8 << self.key_run(last, v);
                }
                for (c, slot) in s.refs_b_child[..self.num_children].iter_mut().enumerate() {
                    if (early & (1u8 << c)) != 0 {
                        *slot |= vbit;
                    }
                }
                let next_pc = if !self.rules.mirror_holds {
                    self.resume(last, v)
                } else if !self.rules.mirror_holds_unmarked {
                    MirPc::Hold
                } else if (last.marker & vbit) != 0 && self.rules.mirror_resumes_marked {
                    self.resume(last, v)
                } else {
                    MirPc::Hold
                };
                s.mir[v].pc = next_pc;
                s.mir[v].kids = early;
                if self.can.late && (last.marker & vbit) == 0 {
                    s.mir[v].slot_by = last.mir[v].run;
                }
            }
            Action::MirHold(v) => {
                let v = v as usize;
                s.holds_a[v] |= 1u8 << self.key_run(last, v);
                s.mir[v].pc = if self.rules.mirror_holds_unmarked {
                    self.resume(last, v)
                } else {
                    MirPc::Read
                };
            }
            Action::MirRead(v) => {
                let v = v as usize;
                s.mir[v].pc = self.resume(last, v);
            }
            Action::MirCheck(v) => {
                let v = v as usize;
                s.mir[v].pc =
                    if (last.vers & (1u8 << v)) != 0 { MirPc::Copy } else { self.give_up() };
            }
            Action::MirCopy { v, o } => {
                let v = v as usize;
                let obit = 1u8 << o;
                if (last.objs[BUCKET_B] & obit) == 0 {
                    s.objs[BUCKET_B] |= obit;
                }
                s.mir[v].copied |= obit;
            }
            Action::MirGiveUp(v) => {
                s.mir[v as usize].pc = self.give_up();
            }
            Action::MirMark(v) => {
                let v = v as usize;
                s.marker |= 1u8 << v;
                s.mir[v].pc =
                    if self.rules.mirror_lists_after_mark { MirPc::List } else { MirPc::Retire };
                s.mir[v].slot_by = NO_SLOT;
            }
            Action::MirList(v) => {
                let v = v as usize;
                let vbit = 1u8 << v;
                let kids = last.referring_in_a(v, self.num_children);
                if !self.can.dead {
                    for (c, slot) in s.refs_b_child[..self.num_children].iter_mut().enumerate() {
                        if (kids & (1u8 << c)) != 0 {
                            *slot |= vbit;
                        }
                    }
                    s.mir[v].pc = MirPc::Retire;
                } else if kids == 0 {
                    s.mir[v].pc = MirPc::Unpin;
                } else {
                    s.mir[v].pc = MirPc::Refer;
                }
                s.mir[v].kids = kids;
            }
            Action::MirRefer(v) => {
                let v = v as usize;
                let vbit = 1u8 << v;
                for (c, slot) in s.refs_b_child[..self.num_children].iter_mut().enumerate() {
                    if (last.mir[v].kids & (1u8 << c)) != 0 {
                        *slot |= vbit;
                    }
                }
                s.mir[v].pc = MirPc::Retire;
            }
            Action::MirRetire(v) => {
                let v = v as usize;
                let vbit = 1u8 << v;
                if !self.rules.mirror_rereads_before_retiring || (last.vers & vbit) != 0 {
                    for c in 0..self.num_children {
                        if (last.mir[v].kids & (1u8 << c)) != 0
                            && (last.refs_a_child[c] & vbit) != 0
                        {
                            s.refs_a_child[c] &= !vbit;
                            s.marked_a[c] |= vbit;
                        }
                    }
                }
                s.mir[v].pc = MirPc::Unpin;
            }
            Action::MirUnhold(v) => {
                let v = v as usize;
                s.holds_a[v] &= !(1u8 << self.key_run(last, v));
                s.mir[v].pc = MirPc::Unpin;
            }
            Action::MirUnpin(v) => {
                let v = v as usize;
                s.pins_b[v] &= !(1u8 << self.key_run(last, v));
                s.mir[v].pc = MirPc::Done;
            }
            Action::MirAgain(v) => {
                let next_run = last.restarts + 1;
                s.mir_anew(v as usize, next_run, self.can.late);
                s.restarts = next_run;
            }
            Action::MirFail(v) => {
                s.mir[v as usize].pc = self.give_up();
            }
            Action::MirRestart(v) => {
                let v = v as usize;
                if self.can.late {
                    match last.mir[v].pc {
                        MirPc::Copy if last.mir[v].copied == last.parts[v] => {
                            s.late_mark[v] |= 1u8 << last.mir[v].run;
                        }
                        MirPc::Refer => {
                            let vbit = 1u8 << v;
                            for (c, slot) in
                                s.late_create_b[..self.num_children].iter_mut().enumerate()
                            {
                                if (last.mir[v].kids & (1u8 << c)) != 0 {
                                    *slot |= vbit;
                                }
                            }
                        }
                        MirPc::Unhold => {
                            s.late_del_hold_a[v] |= 1u8 << self.key_run(last, v);
                        }
                        MirPc::Unpin => {
                            s.late_del_pin_b[v] |= 1u8 << self.key_run(last, v);
                        }
                        _ => {}
                    }
                }
                let next_run = last.restarts + 1;
                s.mir_anew(v, next_run, self.can.late);
                s.restarts = next_run;
            }
            Action::LateCreateB { v, c } => {
                let c = c as usize;
                let vbit = 1u8 << v;
                s.refs_b_child[c] |= vbit;
                s.late_create_b[c] &= !vbit;
            }
            Action::LateMark { v, r } => {
                let v = v as usize;
                let own = !self.rules.marks_own || last.mir[v].slot_by == r;
                if own {
                    s.marker |= 1u8 << v;
                    if self.rules.marks_own {
                        s.mir[v].slot_by = NO_SLOT;
                    }
                }
                s.late_mark[v] &= !(1u8 << r);
            }
            Action::LateDelHoldA { v, r } => {
                let v = v as usize;
                let rbit = 1u8 << r;
                s.holds_a[v] &= !rbit;
                s.late_del_hold_a[v] &= !rbit;
            }
            Action::LateDelPinB { v, r } => {
                let v = v as usize;
                let rbit = 1u8 << r;
                s.pins_b[v] &= !rbit;
                s.late_del_pin_b[v] &= !rbit;
            }
            Action::GcStart { kind, c } => {
                let i = last.passes as usize;
                match kind {
                    GcKind::P => {
                        s.gc[i] = GcPass {
                            pc: GcPc::List,
                            kind: GcKind::P,
                            os: last.objs[BUCKET_A] & !(last.parts_of(last.vers) | last.writing()),
                            ..GcPass::IDLE
                        };
                    }
                    GcKind::Copy => {
                        if self.rules.copy_relists {
                            s.gc[i] = GcPass {
                                pc: GcPc::List,
                                kind: GcKind::Copy,
                                alive: !last.ended,
                                vs: last.vers,
                                ..GcPass::IDLE
                            };
                        } else {
                            let (gone_child, standing_named, standing_has_pin, missed) =
                                self.scan_b(last);
                            let mut mk = [0u8; MAX_CHILDREN];
                            if self.can.dead {
                                for ch in 0..self.num_children {
                                    mk[ch] = last.marked_b[ch] | gone_child[ch];
                                    s.refs_b_child[ch] &= !gone_child[ch];
                                    s.marked_b[ch] |= gone_child[ch];
                                }
                            }
                            s.gc[i] = GcPass {
                                pc: GcPc::List,
                                kind: GcKind::Copy,
                                rs_named: standing_named,
                                rs_has_pin: standing_has_pin,
                                ms: last.marker,
                                os: last.objs[BUCKET_B],
                                mk,
                                missed,
                                ..GcPass::IDLE
                            };
                        }
                    }
                    GcKind::Child => {
                        if self.can.dead {
                            s.gc[i] = GcPass {
                                pc: GcPc::RetireA,
                                kind: GcKind::Child,
                                c,
                                ..GcPass::IDLE
                            };
                        } else {
                            let c_idx = c as usize;
                            s.gc[i] = GcPass {
                                pc: GcPc::Retire,
                                kind: GcKind::Child,
                                c,
                                alive: !(last.rec[c_idx].kind != RecKind::None
                                    && last.rec[c_idx].deleted),
                                ..GcPass::IDLE
                            };
                        }
                    }
                    GcKind::None => unreachable!(),
                }
                s.passes = last.passes + 1;
            }
            Action::GcList(i) => {
                let i = i as usize;
                let g = last.gc[i];
                match g.kind {
                    GcKind::P => {
                        s.gc[i].pc = GcPc::Delete;
                        s.gc[i].rs_named = last.named_refs_a(self.num_children, self.num_versions);
                        s.gc[i].rs_has_pin = false;
                    }
                    GcKind::Copy => {
                        if self.rules.copy_relists {
                            let (gone_child, standing_named, standing_has_pin, missed) =
                                self.scan_b(last);
                            let mut mk = [0u8; MAX_CHILDREN];
                            if self.can.dead {
                                for ch in 0..self.num_children {
                                    mk[ch] = last.marked_b[ch] | gone_child[ch];
                                    s.refs_b_child[ch] &= !gone_child[ch];
                                    s.marked_b[ch] |= gone_child[ch];
                                }
                            }
                            let mut next_g = g;
                            next_g.rs_named = standing_named;
                            next_g.rs_has_pin = standing_has_pin;
                            next_g.ms = last.marker;
                            next_g.os = last.objs[BUCKET_B];
                            next_g.mk = mk;
                            next_g.missed = missed;
                            s.gc[i] = self.copy_next(last, next_g);
                        } else {
                            let mut next_g = g;
                            next_g.alive = !last.ended;
                            next_g.vs = last.vers;
                            s.gc[i] = self.copy_next(last, next_g);
                        }
                    }
                    GcKind::Child | GcKind::None => unreachable!(),
                }
            }
            Action::GcUnhold(i) => {
                let i = i as usize;
                let gm = self.going_markers(&last.gc[i]);
                for (v, slot) in s.holds_a[..self.num_versions].iter_mut().enumerate() {
                    if (gm & (1u8 << v)) != 0 {
                        *slot = 0;
                    }
                }
                s.gc[i].pc = GcPc::Unmark;
            }
            Action::GcReapMarkedPin { v, r } => {
                s.pins_b[v as usize] &= !(1u8 << r);
            }
            Action::GcReapUnmarkedHold { v, r } => {
                s.holds_a[v as usize] &= !(1u8 << r);
            }
            Action::GcReapUnmarkedPin { v, r } => {
                s.pins_b[v as usize] &= !(1u8 << r);
            }
            Action::GcUnmark(i) => {
                let i = i as usize;
                let g = last.gc[i];
                if self.rules.marker_goes_first {
                    s.marker &= !self.going_markers(&g);
                    if self.can.late && !self.copy_kept(&g) {
                        for m in &mut s.mir[..self.num_versions] {
                            m.slot_by = NO_SLOT;
                        }
                    }
                } else {
                    s.objs[BUCKET_B] &= !self.going_parts(last, &g);
                }
                s.gc[i].pc = GcPc::Delete;
            }
            Action::GcDelete(i) => {
                let i = i as usize;
                let g = last.gc[i];
                if g.kind == GcKind::P {
                    s.objs[BUCKET_A] &= !(g.os & !last.parts_of(g.rs_named));
                    s.gc[i] = GcPass { missed: g.missed, ..GcPass::IDLE };
                } else {
                    if self.rules.marker_goes_first {
                        s.objs[BUCKET_B] &= !self.going_parts(last, &g);
                    } else {
                        s.marker &= !self.going_markers(&g);
                        if self.can.late && !self.copy_kept(&g) {
                            for m in &mut s.mir[..self.num_versions] {
                                m.slot_by = NO_SLOT;
                            }
                        }
                    }
                    let pr = Self::prunable(&g);
                    let prune = !self.copy_kept(&g) || (self.rules.prune_copy_marks && pr);
                    if self.can.dead && prune {
                        for ch in 0..self.num_children {
                            s.marked_b[ch] &= !g.mk[ch];
                        }
                    }
                    let mut rem_mk = [0u8; MAX_CHILDREN];
                    if pr {
                        for ch in 0..self.num_children {
                            rem_mk[ch] = g.mk[ch] & s.marked_b[ch];
                        }
                    }
                    s.gc[i] = GcPass { missed: g.missed, mk: rem_mk, ..GcPass::IDLE };
                }
            }
            Action::GcRetire { i, b } => {
                let c = last.gc[i as usize].c as usize;
                if b as usize == BUCKET_A {
                    let rs = last.refs_a_child[c];
                    s.refs_a_child[c] = 0;
                    s.marked_a[c] |= rs;
                } else {
                    let rs = last.refs_b_child[c];
                    s.refs_b_child[c] = 0;
                    s.marked_b[c] |= rs;
                }
            }
            Action::GcRetired(i) => {
                s.gc[i as usize] = GcPass::IDLE;
            }
            Action::GcRetireA(i) => {
                let i = i as usize;
                let c = last.gc[i].c as usize;
                let vbit = 1u8 << last.rec[c].v;
                s.refs_a_child[c] &= !vbit;
                s.marked_a[c] |= vbit;
                s.gc[i].pc = GcPc::RetireB;
            }
            Action::GcRetireB(i) => {
                let i = i as usize;
                let g = last.gc[i];
                let c = g.c as usize;
                let vbit = 1u8 << last.rec[c].v;
                s.refs_b_child[c] &= !vbit;
                s.marked_b[c] |= vbit;
                s.rec[c].passed = true;
                s.gc[i] = GcPass { missed: g.missed, ..GcPass::IDLE };
            }
            Action::GoDown(b) => {
                s.down |= 1u8 << b;
                s.downs = last.downs + 1;
            }
            Action::ComeBack(b) => {
                s.down &= !(1u8 << b);
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        match self.invariants {
            InvariantSet::Standard => vec![
                Property::always("TypeOK", |m: &Self, s: &State| s.type_ok(m)),
                Property::always("NothingNeededGone", |m: &Self, s: &State| {
                    s.nothing_needed_gone(m)
                }),
                Property::always("MarkersWhole", |m: &Self, s: &State| s.markers_whole(m)),
                Property::always("ReferencesNamed", |m: &Self, s: &State| s.references_named(m)),
                Property::always("ChildrenReferred", |m: &Self, s: &State| s.children_referred(m)),
                Property::always("MirroredChildrenOnB", |m: &Self, s: &State| {
                    s.mirrored_children_on_b(m)
                }),
                Property::always("HoldsMarked", |m: &Self, s: &State| s.holds_marked(m)),
                Property::always("MarkedHeld", |m: &Self, s: &State| s.marked_held(m)),
            ],
            InvariantSet::Dead => vec![
                Property::always("TypeOK", |m: &Self, s: &State| s.type_ok(m)),
                Property::always("NothingNeededGone", |m: &Self, s: &State| {
                    s.nothing_needed_gone(m)
                }),
                Property::always("MarkersWhole", |m: &Self, s: &State| s.markers_whole(m)),
                Property::always("ReferencesNamed", |m: &Self, s: &State| s.references_named(m)),
                Property::always("ChildrenReferred", |m: &Self, s: &State| s.children_referred(m)),
                Property::always("MirroredChildrenOnB", |m: &Self, s: &State| {
                    s.mirrored_children_on_b(m)
                }),
                Property::always("HoldsMarked", |m: &Self, s: &State| s.holds_marked(m)),
                Property::always("MarkedHeld", |m: &Self, s: &State| s.marked_held(m)),
                Property::always("NoDeadRefKept", |m: &Self, s: &State| s.no_dead_ref_kept(m)),
                Property::always("NoCopyMarksLeft", |m: &Self, s: &State| s.no_copy_marks_left(m)),
            ],
            InvariantSet::Late => vec![
                Property::always("TypeOK", |m: &Self, s: &State| s.type_ok(m)),
                Property::always("NothingNeededGone", |m: &Self, s: &State| {
                    s.nothing_needed_gone(m)
                }),
                Property::always("MarkersWhole", |m: &Self, s: &State| s.markers_whole(m)),
                Property::always("ReferencesNamed", |m: &Self, s: &State| s.references_named(m)),
                Property::always("HoldsMarked", |m: &Self, s: &State| s.holds_marked(m)),
                Property::always("MarkedHeld", |m: &Self, s: &State| s.marked_held(m)),
            ],
            InvariantSet::Live => vec![
                Property::always("NothingNeededGone", |m: &Self, s: &State| {
                    s.nothing_needed_gone(m)
                }),
                Property::always("MarkersWhole", |m: &Self, s: &State| s.markers_whole(m)),
            ],
        }
    }
}

/// Verifies both the safety invariants and the `MirrorsEnd` liveness property
/// (`\A v \in Versions : mir[v].pc # "idle" ~> mir[v].pc = "done"`) under
/// `FairSpec` (`WF_vars`).
pub fn check_live_config(label: &str, model: BucketsModel, threads: usize) {
    if model.num_children > 1 {
        check_intact_sym(model, threads);
    } else {
        check_intact(model, threads);
    }
    let fairness = model.fairness();
    let graph = StateGraph::build(&model, &fairness);
    for v in 0..model.num_versions {
        let res =
            graph.check_leads_to(|s| s.mir[v].pc != MirPc::Idle, |s| s.mir[v].pc == MirPc::Done);
        assert!(
            !res.violated,
            "{label}: MirrorsEnd violated for version {} ({} states)",
            v + 1,
            res.distinct_states
        );
    }
}

/// Runs all 7 intact configs (`Buckets`, `BucketsThree`, `BucketsVersions`,
/// `BucketsDead`, `BucketsLate`, `BucketsLive` + `MirrorsEnd`, `BucketsLiveVersions`
/// + `MirrorsEnd`), all 19 `No*` rule-removal mutations, and all 5 `Reaches*`
/// reachability witnesses.
pub fn run_all(threads: usize) {
    let (u_default, _) = check_intact_sym(BucketsModel::DEFAULT, threads);
    assert_eq!(u_default, 21_470_845);
    let (u_three, _) = check_intact_sym(BucketsModel::THREE, threads);
    assert_eq!(u_three, 16_418_861);
    let (u_versions, _) = check_intact_sym(BucketsModel::VERSIONS, threads);
    assert_eq!(u_versions, 163_163_129);
    check_intact(BucketsModel::DEAD, threads);
    check_intact_sym(BucketsModel::LATE, threads);
    check_live_config("buckets/BucketsLive", BucketsModel::LIVE, threads);
    check_live_config("buckets/BucketsLiveVersions", BucketsModel::LIVE_VERSIONS, threads);

    // All 19 rule-removal mutations (`No*`).
    check_mutation(
        "buckets/NoCopiesKeptWhileAlive",
        BucketsModel {
            rules: Rules { copies_kept_while_alive: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_VERSIONS
        },
        "MarkersWhole",
        |m, s| s.markers_whole(m),
        threads,
    );
    check_mutation(
        "buckets/NoCopyChecksDead",
        BucketsModel {
            can: CanFlags { drop: false, ..BucketsModel::DEAD.can },
            rules: Rules { copy_checks_dead: false, ..Rules::ALL },
            ..BucketsModel::DEAD
        },
        "NoDeadRefKept",
        |m, s| s.no_dead_ref_kept(m),
        threads,
    );
    check_mutation(
        "buckets/NoCopyRelists",
        BucketsModel {
            rules: Rules { copy_relists: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "NothingNeededGone",
        |m, s| s.nothing_needed_gone(m),
        threads,
    );
    check_mutation(
        "buckets/NoForksLeaveA",
        BucketsModel {
            rules: Rules { forks_leave_a: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "MirroredChildrenOnB",
        |m, s| s.mirrored_children_on_b(m),
        threads,
    );
    check_mutation(
        "buckets/NoForksRecheck",
        BucketsModel {
            rules: Rules { forks_recheck: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "MirroredChildrenOnB",
        |m, s| s.mirrored_children_on_b(m),
        threads,
    );
    check_mutation(
        "buckets/NoForksReferFirst",
        BucketsModel {
            rules: Rules { forks_refer_first: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "NothingNeededGone",
        |m, s| s.nothing_needed_gone(m),
        threads,
    );
    check_mutation(
        "buckets/NoForksRereadBeforeLeaving",
        BucketsModel {
            rules: Rules { forks_reread_before_leaving: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "NothingNeededGone",
        |m, s| s.nothing_needed_gone(m),
        threads,
    );
    check_mutation(
        "buckets/NoMarkerAfterCopy",
        BucketsModel {
            rules: Rules { marker_after_copy: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "MarkersWhole",
        |m, s| s.markers_whole(m),
        threads,
    );
    check_mutation(
        "buckets/NoMarkerGoesFirst",
        BucketsModel {
            rules: Rules { marker_goes_first: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "MarkersWhole",
        |m, s| s.markers_whole(m),
        threads,
    );
    check_mutation(
        "buckets/NoMarksOwn",
        BucketsModel { rules: Rules { marks_own: false, ..Rules::ALL }, ..BucketsModel::LATE },
        "MarkersWhole",
        |m, s| s.markers_whole(m),
        threads,
    );
    check_mutation(
        "buckets/NoMirrorChecks",
        BucketsModel {
            rules: Rules { mirror_checks: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_VERSIONS
        },
        "MarkersWhole",
        |m, s| s.markers_whole(m),
        threads,
    );
    check_mutation(
        "buckets/NoMirrorHolds",
        BucketsModel {
            num_children: 2,
            num_versions: 1,
            num_objects: 2,
            first_parts: 0b11,
            max_passes: 1,
            max_downs: 0,
            max_restarts: 1,
            can: CanFlags { fork: true, mirror: true, ..CanFlags::NONE },
            rules: Rules { mirror_holds: false, ..Rules::ALL },
            invariants: InvariantSet::Standard,
        },
        "MarkedHeld",
        |m, s| s.marked_held(m),
        threads,
    );
    check_mutation(
        "buckets/NoMirrorHoldsUnmarked",
        BucketsModel {
            rules: Rules { mirror_holds_unmarked: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "HoldsMarked",
        |m, s| s.holds_marked(m),
        threads,
    );
    check_mutation(
        "buckets/NoMirrorListsAfterMark",
        BucketsModel {
            rules: Rules { mirror_lists_after_mark: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "MirroredChildrenOnB",
        |m, s| s.mirrored_children_on_b(m),
        threads,
    );
    check_mutation(
        "buckets/NoMirrorPins",
        BucketsModel {
            rules: Rules { mirror_pins: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "MarkersWhole",
        |m, s| s.markers_whole(m),
        threads,
    );
    check_mutation(
        "buckets/NoMirrorRereadsBeforeRetiring",
        BucketsModel {
            rules: Rules { mirror_rereads_before_retiring: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "NothingNeededGone",
        |m, s| s.nothing_needed_gone(m),
        threads,
    );
    check_mutation(
        "buckets/NoMirrorResumesMarked",
        BucketsModel {
            rules: Rules { mirror_resumes_marked: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_BASE
        },
        "MirroredChildrenOnB",
        |m, s| s.mirrored_children_on_b(m),
        threads,
    );
    check_mutation(
        "buckets/NoPruneCopyMarks",
        BucketsModel {
            rules: Rules { prune_copy_marks: false, ..Rules::ALL },
            ..BucketsModel::MUTATION_PRUNE
        },
        "NoCopyMarksLeft",
        |m, s| s.no_copy_marks_left(m),
        threads,
    );
    check_mutation(
        "buckets/NoReleasesOwn",
        BucketsModel {
            num_children: 2,
            num_versions: 1,
            num_objects: 2,
            first_parts: 0b11,
            max_passes: 1,
            max_downs: 0,
            max_restarts: 1,
            can: CanFlags {
                fork: true,
                mirror: true,
                crash: true,
                fail: true,
                late: true,
                ..CanFlags::NONE
            },
            rules: Rules { releases_own: false, ..Rules::ALL },
            invariants: InvariantSet::Late,
        },
        "MarkedHeld",
        |m, s| s.marked_held(m),
        threads,
    );

    // All 5 reachability witnesses (`specs/buckets/mutations/Reaches*.cfg`).
    check_reaches(
        "buckets/ReachesChildMade",
        BucketsModel::MUTATION_BASE,
        "ReachesChildMade",
        |m, s| s.reaches_child_made(m),
        threads,
    );
    check_reaches(
        "buckets/ReachesCopyCollected",
        BucketsModel::MUTATION_BASE,
        "ReachesCopyCollected",
        |m, s| s.reaches_copy_collected(m),
        threads,
    );
    check_reaches(
        "buckets/ReachesLiveCopyPruned",
        BucketsModel::MUTATION_PRUNE,
        "ReachesLiveCopyPruned",
        |m, s| s.reaches_live_copy_pruned(m),
        threads,
    );
    check_reaches(
        "buckets/ReachesMirrorDone",
        BucketsModel::MUTATION_BASE,
        "ReachesMirrorDone",
        |m, s| s.reaches_mirror_done_with_child(m),
        threads,
    );
    check_reaches(
        "buckets/ReachesSharedMirrors",
        BucketsModel::MUTATION_VERSIONS,
        "ReachesSharedMirrors",
        |m, s| s.reaches_shared_mirrors(m),
        threads,
    );
}
