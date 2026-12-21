// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/reader-pins/ReaderPins.tla`.
//!
//! Covers `ReaderPins.cfg`, `ReaderPinsUnpublished.cfg`,
//! `ReaderPinsUnpublishedMulti.cfg`, all 7 `mutations/No*.cfg` rule-removal
//! mutations, and all 4 `mutations/Reaches*.cfg` reachability witnesses.
//! `SYMMETRY ReaderPerms` and `VIEW SafetyView` are encoded in [`State`]'s
//! [`Representative`] implementation while [`State`] itself preserves exact
//! values for `actions`, `next_state`, and reachability properties.

use stateright::{Model, Property, Representative};

use crate::check::{check_intact_sym, check_mutation, check_reaches};

pub const NUM_CELLS: usize = 2;
pub const MAX_READERS: usize = 2;
pub const MAX_SEG: u8 = 2;
pub const MAX_RUNS: usize = 2;
pub const PIN_STALE: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Cell {
    Parent = 0,
    Child = 1,
}

impl Cell {
    #[inline]
    pub const fn idx(self) -> usize {
        self as usize
    }
}

const CELLS: [Cell; NUM_CELLS] = [Cell::Parent, Cell::Child];

/// The 7 safety rules from `AllRules` in `ReaderPins.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub post_pin_state_check: bool,
    pub end_zero_origin_pin: bool,
    pub relist_stale_pins: bool,
    pub halt_on_reap: bool,
    pub stale_breaks_skip: bool,
    pub reader_deadline: bool,
    pub walk_deleted: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        post_pin_state_check: true,
        end_zero_origin_pin: true,
        relist_stale_pins: true,
        halt_on_reap: true,
        stale_breaks_skip: true,
        reader_deadline: true,
        walk_deleted: true,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ReaderPinsModel {
    pub num_readers: usize,
    pub max_seg: u8,
    pub max_time: u8,
    pub max_runs: u8,
    pub decouple_state: bool,
    pub rules: Rules,
}

impl ReaderPinsModel {
    /// Matches `specs/reader-pins/ReaderPins.cfg`.
    pub const DEFAULT: Self = Self {
        num_readers: 2,
        max_seg: 2,
        max_time: 2,
        max_runs: 2,
        decouple_state: false,
        rules: Rules::ALL,
    };

    /// Matches `specs/reader-pins/ReaderPinsUnpublished.cfg`.
    pub const UNPUBLISHED: Self = Self {
        num_readers: 1,
        max_seg: 2,
        max_time: 2,
        max_runs: 2,
        decouple_state: true,
        rules: Rules::ALL,
    };

    /// Matches `specs/reader-pins/ReaderPinsUnpublishedMulti.cfg`.
    pub const UNPUBLISHED_MULTI: Self = Self {
        num_readers: 2,
        max_seg: 2,
        max_time: 0,
        max_runs: 2,
        decouple_state: true,
        rules: Rules::ALL,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReaderPc {
    Idle,
    Recovered,
    Pinned,
    Open,
    Halted,
    Crashed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GcPc {
    Idle,
    ReadHead,
    RelistRefs,
    Apply,
}

/// An expiring reader pin object in the bucket (`<C>refs/<at>/reader-pins/<run>`).
/// Stored in `State::pins` at index `run - 1` because run IDs `1..=MaxRuns` are unique.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Pin {
    pub cell: Cell,
    pub at: u8,
    pub modified: u8,
    pub ver: u8,
}

/// Per-reader state machine (`r_*` functions in `ReaderPins.tla`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ReaderState {
    pub pc: ReaderPc,
    pub cell: Option<Cell>,
    pub head_ver: u8,
    pub state_end: u8,
    pub end: u8,
    pub need_cell: Option<Cell>,
    pub need_seg: u8,
    pub pin_run: u8,
    pub pin_ver: u8,
    pub last_refresh: u8,
    pub saw_reaped: bool,
    pub refreshed: bool,
}

impl ReaderState {
    pub const INIT: Self = Self {
        pc: ReaderPc::Idle,
        cell: None,
        head_ver: 0,
        state_end: 0,
        end: 0,
        need_cell: None,
        need_seg: 0,
        pin_run: 0,
        pin_ver: 0,
        last_refresh: 0,
        saw_reaped: false,
        refreshed: false,
    };
}

/// Unchanged-listing skip digest per cell (intentionally omits pin `modified`/`ver`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SkipDigest {
    pub valid: bool,
    pub head_ver: u8,
    pub state_end: u8,
    pub deleted: bool,
    pub segs: u8,
    pub child_ref: bool,
    pub pin_runs: u8,
}

impl SkipDigest {
    pub const EMPTY: Self = Self {
        valid: false,
        head_ver: 0,
        state_end: 0,
        deleted: false,
        segs: 0,
        child_ref: false,
        pin_runs: 0,
    };
}

/// Complete state of `ReaderPins.tla`.
///
/// Unused reader slots (`num_readers..MAX_READERS`) stay at [`ReaderState::INIT`].
/// [`Representative`] projects onto `VIEW SafetyView` and sorts `readers[..num_readers]`
/// to canonicalize under `SYMMETRY ReaderPerms`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    // Reader state machines (`r_*`)
    pub readers: [ReaderState; MAX_READERS],

    // Bucket state per cell (`parent` = 0, `child` = 1)
    pub head_ver: [u8; NUM_CELLS],
    pub end: [u8; NUM_CELLS],
    pub state_end: [u8; NUM_CELLS],
    pub deleted: [bool; NUM_CELLS],
    /// Bitmask of segments in `1..=MaxSeg` (`bit (s - 1)`).
    pub segs: [u8; NUM_CELLS],
    pub child_ref: bool,

    // Expiring reader pins in bucket, indexed by `run - 1`
    pub pins: [Option<Pin>; MAX_RUNS],
    pub next_run: u8,

    // Bucket clock (`0..=MaxTime`)
    pub clock: u8,

    // Collector pass state
    pub gc_pc: GcPc,
    pub gc_cell: Option<Cell>,
    pub gc_state_end: u8,
    pub gc_deleted: bool,
    /// `gc_first_pins[run - 1] = Some(modified)` from `first_listing`.
    pub gc_first_pins: [Option<u8>; MAX_RUNS],
    /// Bitmask of `run \in 1..=MaxRuns` (`bit (run - 1)`) present at `first_listing`.
    pub gc_first_runs: u8,
    /// Bitmask of `at \in 1..=MaxSeg` (`bit (at - 1)`) kept alive after relist.
    pub gc_active_ats: u8,
    /// Bitmask of `run \in 1..=MaxRuns` (`bit (run - 1)`) decided to reap.
    pub gc_reap_runs: u8,
    pub gc_saw_new_ref: bool,

    // Unchanged-listing skip digest per cell
    pub skip_digest: [SkipDigest; NUM_CELLS],

    // Verification witnesses
    pub skipped_while_stale: bool,
    pub reaped_fresh_pin: bool,
    pub skipped_after_refresh: bool,
    pub reclaimed_after_crash: bool,

    // Active reader count (`1..=MAX_READERS`) for `Representative` symmetry
    pub num_readers: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    WriterCommit(Cell),
    PublishState(Cell),
    DeleteCell(Cell),
    Tick,
    ReaderReadTrusted { r: u8, c: Cell },
    ReaderAcquirePin(u8),
    ReaderPostPinCheck(u8),
    ReaderRefresh(u8),
    ReaderClose(u8),
    ReaderCrash(u8),
    GcFirstList(Cell),
    GcReadHead,
    GcRelistRefs,
    GcApply,
}

#[inline]
const fn seg_bit(seg: u8) -> u8 {
    1u8 << (seg - 1)
}

#[inline]
const fn has_seg(mask: u8, seg: u8) -> bool {
    (mask & seg_bit(seg)) != 0
}

#[inline]
const fn is_stale(modified: u8, clock: u8) -> bool {
    modified + PIN_STALE <= clock
}

#[inline]
fn filter_segs_ge(mask: u8, min_seg: u8) -> u8 {
    let mut out = 0u8;
    for seg in 1..=MAX_SEG {
        let bit = seg_bit(seg);
        if (mask & bit) != 0 && seg >= min_seg {
            out |= bit;
        }
    }
    out
}

#[inline]
fn filter_segs_le(mask: u8, max_seg: u8) -> u8 {
    let mut out = 0u8;
    for seg in 1..=MAX_SEG {
        let bit = seg_bit(seg);
        if (mask & bit) != 0 && seg <= max_seg {
            out |= bit;
        }
    }
    out
}

impl State {
    #[inline]
    fn pin_runs(&self, c: Cell) -> u8 {
        let mut runs = 0u8;
        for (idx, pin) in self.pins.iter().enumerate() {
            if let Some(p) = pin
                && p.cell == c
            {
                runs |= 1u8 << idx;
            }
        }
        runs
    }

    #[inline]
    fn has_stale_pin(&self, c: Cell) -> bool {
        self.pins
            .iter()
            .any(|pin| matches!(pin, Some(p) if p.cell == c && is_stale(p.modified, self.clock)))
    }

    /// `ReaderSelfExpired(r)` from `ReaderPins.tla`.
    #[inline]
    fn reader_self_expired(&self, r: usize) -> bool {
        let rs = self.readers[r];
        rs.pin_run > 0 && is_stale(rs.last_refresh, self.clock)
    }

    /// `DigestOf(c)` from `ReaderPins.tla`.
    #[inline]
    fn digest_of(&self, c: Cell) -> SkipDigest {
        let ci = c.idx();
        SkipDigest {
            valid: true,
            head_ver: self.head_ver[ci],
            state_end: self.state_end[ci],
            deleted: self.deleted[ci],
            segs: self.segs[ci],
            child_ref: if c == Cell::Parent { self.child_ref } else { false },
            pin_runs: self.pin_runs(c),
        }
    }

    /// `LiveDigest(c)` from `ReaderPins.tla`.
    #[inline]
    fn live_digest(&self, c: Cell) -> SkipDigest {
        let ci = c.idx();
        let d = self.skip_digest[ci];
        let expected_child_ref = if c == Cell::Parent { self.child_ref } else { false };
        if d.valid
            && d.head_ver == self.head_ver[ci]
            && d.state_end == self.state_end[ci]
            && d.deleted == self.deleted[ci]
            && d.segs == self.segs[ci]
            && d.child_ref == expected_child_ref
        {
            d
        } else {
            SkipDigest::EMPTY
        }
    }

    /// `TypeOK` invariant from `ReaderPins.tla`.
    pub fn type_ok(&self, model: &ReaderPinsModel) -> bool {
        let seg_domain_mask = (1u8 << model.max_seg) - 1;
        let cells_ok = (0..NUM_CELLS).all(|ci| {
            (1..=2).contains(&self.head_ver[ci])
                && self.end[ci] <= model.max_seg
                && self.state_end[ci] <= model.max_seg
                && (self.segs[ci] & !seg_domain_mask) == 0
        });
        let readers_ok =
            (0..model.num_readers).all(|r| self.readers[r].last_refresh <= model.max_time);
        cells_ok
            && (1..=(model.max_runs + 1)).contains(&self.next_run)
            && self.clock <= model.max_time
            && readers_ok
    }

    /// `LiveReaderSegmentsPresent` invariant from `ReaderPins.tla`.
    pub fn live_reader_segments_present(&self) -> bool {
        (0..self.num_readers as usize).all(|r| {
            let rs = self.readers[r];
            if rs.pc == ReaderPc::Open && rs.need_seg > 0 && !self.reader_self_expired(r) {
                let Some(need_cell) = rs.need_cell else {
                    return false;
                };
                has_seg(self.segs[need_cell.idx()], rs.need_seg)
            } else {
                true
            }
        })
    }

    /// `NoUnhaltedAfterReapDetected` invariant from `ReaderPins.tla`.
    pub fn no_unhalted_after_reap_detected(&self) -> bool {
        (0..self.num_readers as usize)
            .all(|r| !self.readers[r].saw_reaped || self.readers[r].pc != ReaderPc::Open)
    }

    /// `RefreshedPinNeverReaped` invariant from `ReaderPins.tla`.
    pub fn refreshed_pin_never_reaped(&self) -> bool {
        !self.reaped_fresh_pin
    }

    /// `NoStuckStaleSkip` invariant from `ReaderPins.tla`.
    pub fn no_stuck_stale_skip(&self) -> bool {
        !self.skipped_while_stale
    }

    /// Negation of `NoDeletedWalk` (positive witness for `ReachesDeletedWalk.cfg`).
    pub fn reaches_deleted_walk(&self) -> bool {
        (0..self.num_readers as usize).any(|r| {
            let rs = self.readers[r];
            if rs.pc != ReaderPc::Open || self.reader_self_expired(r) {
                return false;
            }
            let Some(c) = rs.cell else {
                return false;
            };
            let ci = c.idx();
            self.deleted[ci]
                && rs.end > self.state_end[ci]
                && self.skip_digest[ci] == self.digest_of(c)
                && has_seg(self.segs[ci], rs.end)
        })
    }

    /// Negation of `NoEndZeroForkSurvivesDelete` (positive witness for
    /// `ReachesEndZeroForkSurvivesDelete.cfg`).
    pub fn reaches_end_zero_fork_survives_delete(&self) -> bool {
        let parent = Cell::Parent.idx();
        let child = Cell::Child.idx();
        self.deleted[child]
            && !self.child_ref
            && self.state_end[parent] > 1
            && has_seg(self.segs[parent], 1)
            && (0..self.num_readers as usize).any(|r| {
                let rs = self.readers[r];
                rs.pc == ReaderPc::Open && rs.cell == Some(Cell::Child) && rs.end == 0
            })
    }
}

impl Representative for State {
    fn representative(&self) -> Self {
        let mut out = *self;

        // `VIEW SafetyView`: zero pure reachability witness flags.
        for r in &mut out.readers {
            r.refreshed = false;
        }
        out.skipped_after_refresh = false;
        out.reclaimed_after_crash = false;

        // `VIEW SafetyView`: collapse dead skip digests via `LiveDigest(c)`.
        for c in CELLS {
            out.skip_digest[c.idx()] = self.live_digest(c);
        }

        // `SYMMETRY ReaderPerms`: no non-reader field references reader indices,
        // so sorting the active reader slots gives the unique orbit representative.
        let n = out.num_readers as usize;
        if n == 2 && out.readers[1] < out.readers[0] {
            out.readers.swap(0, 1);
        } else if n > 2 {
            out.readers[..n].sort_unstable();
        }

        out
    }
}

impl Model for ReaderPinsModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        assert!(
            (1..=MAX_READERS).contains(&self.num_readers),
            "num_readers must be in 1..={MAX_READERS}"
        );
        assert!((1..=MAX_SEG).contains(&self.max_seg), "max_seg must be in 1..={MAX_SEG}");
        assert!(
            (1..=MAX_RUNS).contains(&(self.max_runs as usize)),
            "max_runs must be in 1..={MAX_RUNS}"
        );
        assert!(self.max_time <= u8::MAX - PIN_STALE, "max_time must not overflow PIN_STALE check");

        vec![State {
            readers: [ReaderState::INIT; MAX_READERS],
            head_ver: [1, 1],
            end: [1, 0],
            state_end: [1, 0],
            deleted: [false, false],
            segs: [seg_bit(1), 0],
            child_ref: true,
            pins: [None; MAX_RUNS],
            next_run: 1,
            clock: 0,
            gc_pc: GcPc::Idle,
            gc_cell: None,
            gc_state_end: 0,
            gc_deleted: false,
            gc_first_pins: [None; MAX_RUNS],
            gc_first_runs: 0,
            gc_active_ats: 0,
            gc_reap_runs: 0,
            gc_saw_new_ref: false,
            skip_digest: [SkipDigest::EMPTY; NUM_CELLS],
            skipped_while_stale: false,
            reaped_fresh_pin: false,
            skipped_after_refresh: false,
            reclaimed_after_crash: false,
            num_readers: self.num_readers as u8,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        // --- Writer actions ---
        for c in CELLS {
            let ci = c.idx();
            if !s.deleted[ci] {
                if s.end[ci] < self.max_seg {
                    actions.push(Action::WriterCommit(c));
                }
                if self.decouple_state && s.state_end[ci] < s.end[ci] {
                    actions.push(Action::PublishState(c));
                }
                actions.push(Action::DeleteCell(c));
            }
        }

        // --- Clock ---
        if s.clock < self.max_time {
            actions.push(Action::Tick);
        }

        // --- Reader actions ---
        for r in 0..self.num_readers {
            let r_u8 = r as u8;
            let rs = s.readers[r];
            match rs.pc {
                ReaderPc::Idle => {
                    for c in CELLS {
                        let ci = c.idx();
                        if !s.deleted[ci] {
                            let (need_cell, need_seg) =
                                if s.end[ci] > 0 { (c, s.end[ci]) } else { (Cell::Parent, 1) };
                            if has_seg(s.segs[need_cell.idx()], need_seg) {
                                actions.push(Action::ReaderReadTrusted { r: r_u8, c });
                            }
                        }
                    }
                }
                ReaderPc::Recovered => {
                    let take_pin = rs.end > 0
                        || (self.rules.end_zero_origin_pin && rs.cell == Some(Cell::Child));
                    if !take_pin || s.next_run <= self.max_runs {
                        actions.push(Action::ReaderAcquirePin(r_u8));
                    }
                }
                ReaderPc::Pinned => {
                    actions.push(Action::ReaderPostPinCheck(r_u8));
                }
                ReaderPc::Open => {
                    if rs.pin_run > 0 && rs.pin_ver < 3 {
                        actions.push(Action::ReaderRefresh(r_u8));
                    }
                    actions.push(Action::ReaderClose(r_u8));
                    actions.push(Action::ReaderCrash(r_u8));
                }
                ReaderPc::Halted => {
                    actions.push(Action::ReaderClose(r_u8));
                }
                ReaderPc::Crashed => {}
            }
        }

        // --- 2-Phase Collector Pass ---
        match s.gc_pc {
            GcPc::Idle => {
                for c in CELLS {
                    actions.push(Action::GcFirstList(c));
                }
            }
            GcPc::ReadHead => actions.push(Action::GcReadHead),
            GcPc::RelistRefs => actions.push(Action::GcRelistRefs),
            GcPc::Apply => actions.push(Action::GcApply),
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::WriterCommit(c) => {
                let ci = c.idx();
                let next_end = last.end[ci] + 1;
                s.end[ci] = next_end;
                s.segs[ci] |= seg_bit(next_end);
                if !self.decouple_state {
                    s.state_end[ci] = next_end;
                }
            }
            Action::PublishState(c) => {
                let ci = c.idx();
                s.state_end[ci] = last.end[ci];
            }
            Action::DeleteCell(c) => {
                let ci = c.idx();
                s.deleted[ci] = true;
                s.head_ver[ci] = 2;
            }
            Action::Tick => {
                s.clock = last.clock + 1;
            }
            Action::ReaderReadTrusted { r, c } => {
                let r = r as usize;
                let ci = c.idx();
                let (need_cell, need_seg) =
                    if last.end[ci] > 0 { (c, last.end[ci]) } else { (Cell::Parent, 1) };
                s.readers[r] = ReaderState {
                    pc: ReaderPc::Recovered,
                    cell: Some(c),
                    head_ver: last.head_ver[ci],
                    state_end: last.state_end[ci],
                    end: last.end[ci],
                    need_cell: Some(need_cell),
                    need_seg,
                    pin_run: 0,
                    pin_ver: 0,
                    last_refresh: 0,
                    saw_reaped: false,
                    refreshed: false,
                };
            }
            Action::ReaderAcquirePin(r) => {
                let r = r as usize;
                let lr = last.readers[r];
                let take_pin =
                    lr.end > 0 || (self.rules.end_zero_origin_pin && lr.cell == Some(Cell::Child));
                if take_pin {
                    let (pin_cell, pin_at) =
                        if lr.end > 0 { (lr.cell?, lr.end) } else { (Cell::Parent, 1) };
                    let run = last.next_run;
                    s.pins[(run - 1) as usize] =
                        Some(Pin { cell: pin_cell, at: pin_at, modified: last.clock, ver: 1 });
                    s.next_run = run + 1;
                    s.readers[r].pin_run = run;
                    s.readers[r].pin_ver = 1;
                    s.readers[r].last_refresh = last.clock;
                    s.readers[r].pc = ReaderPc::Pinned;
                } else {
                    s.readers[r].pc = ReaderPc::Open;
                }
            }
            Action::ReaderPostPinCheck(r) => {
                let r = r as usize;
                let lr = last.readers[r];
                let ci = lr.cell?.idx();
                let head_ok = !last.deleted[ci] && last.head_ver[ci] == lr.head_ver;
                let state_ok =
                    !self.rules.post_pin_state_check || last.state_end[ci] == lr.state_end;
                let lease_ok = !self.rules.reader_deadline || !last.reader_self_expired(r);
                if head_ok && state_ok && lease_ok {
                    s.readers[r].pc = ReaderPc::Open;
                } else {
                    if lr.pin_run > 0 {
                        s.pins[(lr.pin_run - 1) as usize] = None;
                    }
                    s.readers[r] = ReaderState {
                        saw_reaped: lr.saw_reaped,
                        refreshed: lr.refreshed,
                        ..ReaderState::INIT
                    };
                }
            }
            Action::ReaderRefresh(r) => {
                let r = r as usize;
                let lr = last.readers[r];
                let run_idx = (lr.pin_run - 1) as usize;
                match last.pins[run_idx] {
                    Some(mut upd) if upd.ver == lr.pin_ver => {
                        if self.rules.reader_deadline && last.reader_self_expired(r) {
                            s.readers[r].pc = ReaderPc::Halted;
                        } else {
                            upd.modified = last.clock;
                            upd.ver += 1;
                            s.pins[run_idx] = Some(upd);
                            s.readers[r].pin_ver = lr.pin_ver + 1;
                            s.readers[r].last_refresh = last.clock;
                            s.readers[r].refreshed = true;
                        }
                    }
                    _ => {
                        s.readers[r].saw_reaped = true;
                        if self.rules.halt_on_reap {
                            s.readers[r].pc = ReaderPc::Halted;
                        }
                    }
                }
            }
            Action::ReaderClose(r) => {
                let r = r as usize;
                let lr = last.readers[r];
                if lr.pin_run > 0 {
                    s.pins[(lr.pin_run - 1) as usize] = None;
                }
                // `ReaderClose` keeps `r_refreshed` unchanged per `ReaderPins.tla`.
                s.readers[r] = ReaderState { refreshed: lr.refreshed, ..ReaderState::INIT };
            }
            Action::ReaderCrash(r) => {
                s.readers[r as usize].pc = ReaderPc::Crashed;
            }
            Action::GcFirstList(c) => {
                let digest = last.digest_of(c);
                let stale_now = last.has_stale_pin(c);
                let can_skip = last.skip_digest[c.idx()] == digest
                    && (!self.rules.stale_breaks_skip || !stale_now);
                if can_skip {
                    s.skipped_while_stale = last.skipped_while_stale || stale_now;
                    let any_open_refreshed = (0..self.num_readers).any(|r| {
                        let rs = last.readers[r];
                        rs.refreshed && rs.pc == ReaderPc::Open
                    });
                    s.skipped_after_refresh = last.skipped_after_refresh || any_open_refreshed;
                } else {
                    s.gc_pc = GcPc::ReadHead;
                    s.gc_cell = Some(c);
                    let mut first_pins = [None; MAX_RUNS];
                    for (idx, pin) in last.pins.iter().enumerate() {
                        if let Some(p) = pin
                            && p.cell == c
                        {
                            first_pins[idx] = Some(p.modified);
                        }
                    }
                    s.gc_first_pins = first_pins;
                    s.gc_first_runs = last.pin_runs(c);
                }
            }
            Action::GcReadHead => {
                let ci = last.gc_cell?.idx();
                s.gc_state_end = last.state_end[ci];
                s.gc_deleted = last.deleted[ci];
                s.gc_pc = GcPc::RelistRefs;
            }
            Action::GcRelistRefs => {
                let c = last.gc_cell?;
                let mut active_ats =
                    if c == Cell::Parent && last.child_ref { seg_bit(1) } else { 0 };
                let mut reap_runs = 0u8;
                let mut reaped_fresh_now = false;
                let mut now_runs = 0u8;

                for (idx, pin) in last.pins.iter().enumerate() {
                    if let Some(p) = pin
                        && p.cell == c
                    {
                        let rbit = 1u8 << idx;
                        now_runs |= rbit;
                        let stale_now = is_stale(p.modified, last.clock);
                        let stale_first =
                            last.gc_first_pins[idx].is_some_and(|m| is_stale(m, last.clock));
                        let reap = if self.rules.relist_stale_pins {
                            stale_now
                        } else {
                            stale_now || stale_first
                        };
                        // Pass 1 keeps origins with stale pins active while reaping only the
                        // stale pins; pass 2 reclaims the origin once refs/<at>/ is empty.
                        active_ats |= seg_bit(p.at);
                        if reap {
                            reap_runs |= rbit;
                            if !stale_now {
                                reaped_fresh_now = true;
                            }
                        }
                    }
                }

                s.gc_active_ats = active_ats;
                s.gc_reap_runs = reap_runs;
                s.gc_saw_new_ref = (now_runs & !last.gc_first_runs) != 0;
                s.reaped_fresh_pin = last.reaped_fresh_pin || reaped_fresh_now;
                s.gc_first_pins = [None; MAX_RUNS];
                s.gc_first_runs = 0;
                s.gc_pc = GcPc::Apply;
            }
            Action::GcApply => {
                let c = last.gc_cell?;
                let ci = c.idx();
                let keep_live = if last.gc_deleted {
                    0
                } else {
                    filter_segs_ge(last.segs[ci], last.gc_state_end)
                };
                let resolved = if last.gc_deleted && !self.rules.walk_deleted {
                    filter_segs_le(last.gc_active_ats, last.gc_state_end)
                } else {
                    last.gc_active_ats
                };
                let keep_segs = keep_live | (last.segs[ci] & resolved);
                let deleted_any = (last.segs[ci] & !keep_segs) != 0;
                let dead = last.gc_deleted && last.gc_active_ats == 0;

                let mut reaping_fresh_now = false;
                for (idx, pin) in last.pins.iter().enumerate() {
                    if (last.gc_reap_runs & (1u8 << idx)) != 0 {
                        if let Some(p) = pin
                            && !is_stale(p.modified, last.clock)
                        {
                            reaping_fresh_now = true;
                        }
                        s.pins[idx] = None;
                    }
                }

                let deleted_segs = last.segs[ci] & !keep_segs;
                let crashed_reclaimed = (0..self.num_readers).any(|r| {
                    let rs = last.readers[r];
                    rs.pc == ReaderPc::Crashed
                        && rs.pin_run > 0
                        && last.pins[(rs.pin_run - 1) as usize].is_none()
                        && rs.need_cell == Some(c)
                        && rs.need_seg > 0
                        && (deleted_segs & seg_bit(rs.need_seg)) != 0
                });

                let recorded_digest =
                    if last.gc_saw_new_ref || last.gc_reap_runs != 0 || deleted_any {
                        SkipDigest::EMPTY
                    } else {
                        last.digest_of(c)
                    };

                s.segs[ci] = keep_segs;
                if c == Cell::Child && dead {
                    s.child_ref = false;
                }
                s.skip_digest[ci] = recorded_digest;
                s.reaped_fresh_pin = last.reaped_fresh_pin || reaping_fresh_now;
                s.reclaimed_after_crash = last.reclaimed_after_crash || crashed_reclaimed;
                s.gc_pc = GcPc::Idle;
                s.gc_cell = None;
                s.gc_state_end = 0;
                s.gc_deleted = false;
                s.gc_first_pins = [None; MAX_RUNS];
                s.gc_first_runs = 0;
                s.gc_active_ats = 0;
                s.gc_reap_runs = 0;
                s.gc_saw_new_ref = false;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("TypeOK", |m: &Self, s: &State| s.type_ok(m)),
            Property::always("LiveReaderSegmentsPresent", |_, s: &State| {
                s.live_reader_segments_present()
            }),
            Property::always("NoUnhaltedAfterReapDetected", |_, s: &State| {
                s.no_unhalted_after_reap_detected()
            }),
            Property::always("RefreshedPinNeverReaped", |_, s: &State| {
                s.refreshed_pin_never_reaped()
            }),
            Property::always("NoStuckStaleSkip", |_, s: &State| s.no_stuck_stale_skip()),
        ]
    }
}

/// Runs all intact models (`ReaderPinsUnpublished`, `ReaderPinsUnpublishedMulti`,
/// `ReaderPins`), all 7 `No*` rule-removal mutations, and all 4 `Reaches*`
/// reachability witnesses.
pub fn run_all(threads: usize) {
    let (u1, _) = check_intact_sym(ReaderPinsModel::UNPUBLISHED, threads);
    assert_eq!(u1, 6_172_068);
    let (u2, _) = check_intact_sym(ReaderPinsModel::UNPUBLISHED_MULTI, threads);
    assert_eq!(u2, 18_557_724);
    let (u3, _) = check_intact_sym(ReaderPinsModel::DEFAULT, threads);
    assert_eq!(u3, 47_967_057);

    // All 7 rule-removal mutations (`No*`).
    check_mutation(
        "reader-pins/NoEndZeroOriginPin",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 2,
            max_time: 0,
            max_runs: 1,
            decouple_state: false,
            rules: Rules { end_zero_origin_pin: false, ..Rules::ALL },
        },
        "LiveReaderSegmentsPresent",
        |_, s| s.live_reader_segments_present(),
        threads,
    );
    check_mutation(
        "reader-pins/NoHaltOnReap",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 1,
            max_time: 2,
            max_runs: 1,
            decouple_state: false,
            rules: Rules { halt_on_reap: false, ..Rules::ALL },
        },
        "NoUnhaltedAfterReapDetected",
        |_, s| s.no_unhalted_after_reap_detected(),
        threads,
    );
    check_mutation(
        "reader-pins/NoPostPinStateCheck",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 2,
            max_time: 0,
            max_runs: 1,
            decouple_state: false,
            rules: Rules { post_pin_state_check: false, ..Rules::ALL },
        },
        "LiveReaderSegmentsPresent",
        |_, s| s.live_reader_segments_present(),
        threads,
    );
    check_mutation(
        "reader-pins/NoReaderDeadline",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 2,
            max_time: 2,
            max_runs: 1,
            decouple_state: false,
            rules: Rules { reader_deadline: false, ..Rules::ALL },
        },
        "LiveReaderSegmentsPresent",
        |_, s| s.live_reader_segments_present(),
        threads,
    );
    check_mutation(
        "reader-pins/NoRelistStalePins",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 1,
            max_time: 2,
            max_runs: 1,
            decouple_state: false,
            rules: Rules { relist_stale_pins: false, ..Rules::ALL },
        },
        "RefreshedPinNeverReaped",
        |_, s| s.refreshed_pin_never_reaped(),
        threads,
    );
    check_mutation(
        "reader-pins/NoStaleBreaksSkip",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 1,
            max_time: 2,
            max_runs: 1,
            decouple_state: false,
            rules: Rules { stale_breaks_skip: false, ..Rules::ALL },
        },
        "NoStuckStaleSkip",
        |_, s| s.no_stuck_stale_skip(),
        threads,
    );
    check_mutation(
        "reader-pins/NoWalkDeleted",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 2,
            max_time: 0,
            max_runs: 1,
            decouple_state: true,
            rules: Rules { walk_deleted: false, ..Rules::ALL },
        },
        "LiveReaderSegmentsPresent",
        |_, s| s.live_reader_segments_present(),
        threads,
    );

    // All 4 reachability witnesses (`specs/reader-pins/mutations/Reaches*.cfg`).
    // Checked without `Representative` (`SafetyView`) so witness flags
    // (`r_refreshed`, `skipped_after_refresh`, `reclaimed_after_crash`) remain observable.
    check_reaches(
        "reader-pins/ReachesCrashExpireAndReclaim",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 2,
            max_time: 2,
            max_runs: 1,
            decouple_state: false,
            rules: Rules::ALL,
        },
        "ReachesCrashExpireAndReclaim",
        |_, s| s.reclaimed_after_crash,
        threads,
    );
    check_reaches(
        "reader-pins/ReachesDeletedWalk",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 2,
            max_time: 0,
            max_runs: 1,
            decouple_state: true,
            rules: Rules::ALL,
        },
        "ReachesDeletedWalk",
        |_, s| s.reaches_deleted_walk(),
        threads,
    );
    check_reaches(
        "reader-pins/ReachesEndZeroForkSurvivesDelete",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 2,
            max_time: 0,
            max_runs: 1,
            decouple_state: false,
            rules: Rules::ALL,
        },
        "ReachesEndZeroForkSurvivesDelete",
        |_, s| s.reaches_end_zero_fork_survives_delete(),
        threads,
    );
    check_reaches(
        "reader-pins/ReachesRefreshAndSkip",
        ReaderPinsModel {
            num_readers: 1,
            max_seg: 1,
            max_time: 1,
            max_runs: 1,
            decouple_state: false,
            rules: Rules::ALL,
        },
        "ReachesRefreshAndSkip",
        |_, s| s.skipped_after_refresh,
        threads,
    );
}
