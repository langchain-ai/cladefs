// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/part-slabs/PartSlabs.tla`.

use smallvec::SmallVec;
use stateright::{Model, Property};

pub const NUM_VMS: usize = 2;
pub const NUM_PARTS: usize = 3; // 0 = pa (A), 1 = pb (B), 2 = pd (D)
pub const NUM_SLABS: usize = 3; // 0 = sA (A), 1 = sB (B), 2 = sD (D)
pub const MAX_EVICTORS: usize = 2;
pub const MAX_OFFSETS: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CanFlags {
    pub zeros: bool,
    pub freeze: bool,
    pub punch: bool,
}

impl CanFlags {
    pub const ALL: Self = Self { zeros: true, freeze: true, punch: true };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub own_tokens: bool,
    pub waits_for_staged: bool,
    pub scoped_waits: bool,
    pub kill_before_let_go: bool,
    pub copy_under_lock: bool,
    pub eviction_keeps_private: bool,
    pub maps_keep_private: bool,
    pub register_once: bool,
    pub watchdog: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        own_tokens: true,
        waits_for_staged: true,
        scoped_waits: true,
        kill_before_let_go: true,
        copy_under_lock: true,
        eviction_keeps_private: true,
        maps_keep_private: true,
        register_once: true,
        watchdog: true,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PartSlabsModel {
    pub num_evictors: usize,
    pub num_offsets: usize,
    pub private_max: u8,
    pub max_maps: u8,
    pub max_writes: u8,
    pub max_evictions: u8,
    pub max_freezes: u8,
    pub can: CanFlags,
    pub rules: Rules,
}

impl PartSlabsModel {
    /// Matches `specs/part-slabs/PartSlabs.cfg`.
    pub const DEFAULT: Self = Self {
        num_evictors: 2,
        num_offsets: 1,
        private_max: 1,
        max_maps: 2,
        max_writes: 2,
        max_evictions: 2,
        max_freezes: 1,
        can: CanFlags::ALL,
        rules: Rules::ALL,
    };

    /// Matches `specs/part-slabs/PartSlabsAround.cfg`.
    pub const AROUND: Self = Self {
        num_evictors: 2,
        num_offsets: 2,
        private_max: 1,
        max_maps: 2,
        max_writes: 2,
        max_evictions: 2,
        max_freezes: 0,
        can: CanFlags { zeros: false, freeze: false, punch: true },
        rules: Rules::ALL,
    };

    /// Matches `specs/part-slabs/PartSlabsWide.cfg`.
    pub const WIDE: Self = Self {
        num_evictors: 2,
        num_offsets: 2,
        private_max: 1,
        max_maps: 3,
        max_writes: 2,
        max_evictions: 2,
        max_freezes: 1,
        can: CanFlags::ALL,
        rules: Rules::ALL,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SlabOwner {
    Free,
    Part(u8),
    Token(u8),
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Slot {
    Absent,
    Present(u8),
    Evicting { s: u8, e: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum EvState {
    Idle,
    Unmap { s: u8, p: u8, todo: u8 },
    Free { s: u8, p: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum WinVal {
    None,
    Zero,
    Part(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PteVal {
    None,
    Zero,
    Slab(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OpKind {
    Map,
    Unmap,
    Evict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum MsgPart {
    None,
    Zero,
    Part(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Msg {
    pub op: OpKind,
    pub o: u8,
    pub os: u8,
    pub s: Option<u8>,
    pub p: MsgPart,
    pub id: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Inst {
    None,
    Zeros,
    Slab { s: u8, p: u8 },
    Priv { base: Option<u8>, named: Option<u8>, w: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum VmState {
    Running,
    Frozen,
    Dead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CopyLook {
    pub o: u8,
    pub s: u8,
    pub named: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct State {
    pub owner: [SlabOwner; NUM_SLABS],
    pub held: [Option<u8>; NUM_SLABS],
    pub slot: [Slot; NUM_PARTS],
    pub staged: [u8; NUM_SLABS],
    pub regs: [[u8; NUM_VMS]; NUM_PARTS],
    pub quar: [Option<[Option<u8>; NUM_VMS]>; NUM_SLABS],
    pub ev: [EvState; MAX_EVICTORS],
    pub win: [[WinVal; MAX_OFFSETS]; NUM_VMS],
    pub pte: [[PteVal; MAX_OFFSETS]; NUM_VMS],
    pub q: [SmallVec<[Msg; 8]>; NUM_VMS],
    pub sent: [u8; NUM_VMS],
    pub inst: [[Inst; MAX_OFFSETS]; NUM_VMS],
    pub acked: [u8; NUM_VMS],
    pub wrote: [[u8; MAX_OFFSETS]; NUM_VMS],
    pub vst: [VmState; NUM_VMS],
    pub cp: [Option<CopyLook>; NUM_VMS],
    pub maps: u8,
    pub writes: u8,
    pub evictions: u8,
    pub freezes: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    MapReq { v: u8, o: u8, x: WinVal },
    Fault { v: u8, o: u8 },
    Fill(u8),
    EvStart { e: u8, p: u8 },
    EvUnmapDone(u8),
    EvUnmapOne { e: u8, v: u8, o: u8 },
    EvFree(u8),
    Release { s: u8, punch: bool },
    Kill(u8),
    LetGo(u8),
    Receive(u8),
    Copy(u8),
    Freeze(u8),
    Thaw(u8),
    Write { v: u8, o: u8 },
}

fn mappable_parts(v: usize) -> [u8; 2] {
    if v == 0 { [0, 2] } else { [1, 2] }
}

fn vm_holds_slab(v: usize, s: u8) -> bool {
    s == 2 || s as usize == v
}

impl State {
    fn send(&mut self, v: usize, mut msg: Msg) {
        self.sent[v] += 1;
        msg.id = self.sent[v];
        self.q[v].push(msg);
    }

    fn private_count(&self, v: usize, num_offsets: usize) -> u8 {
        let mut c = 0;
        for o in 0..num_offsets {
            if matches!(self.inst[v][o], Inst::Priv { .. }) {
                c += 1;
            }
        }
        c
    }

    fn scope(&self, model: PartSlabsModel, s: usize) -> u8 {
        if !model.rules.scoped_waits {
            0b11
        } else if !model.rules.waits_for_staged {
            match s {
                0 => 0b01,
                1 => 0b10,
                _ => 0,
            }
        } else {
            self.staged[s]
        }
    }

    pub fn no_stale_install(&self, num_offsets: usize) -> bool {
        (0..NUM_VMS).all(|v| {
            self.vst[v] == VmState::Dead
                || (0..num_offsets).all(|o| match self.inst[v][o] {
                    Inst::Slab { s, p } => self.held[s as usize] == Some(p),
                    _ => true,
                })
        })
    }

    pub fn no_stale_copy(&self, num_offsets: usize) -> bool {
        (0..NUM_VMS).all(|v| {
            (0..num_offsets).all(|o| match self.inst[v][o] {
                Inst::Priv { base, named, .. } => base == named,
                _ => true,
            })
        })
    }

    pub fn no_lost_write(&self, num_offsets: usize) -> bool {
        (0..NUM_VMS).all(|v| {
            (0..num_offsets).all(|o| {
                self.wrote[v][o] == 0
                    || matches!(self.inst[v][o], Inst::Priv { w, .. } if w == self.wrote[v][o])
            })
        })
    }

    pub fn arenas_held(&self, num_offsets: usize) -> bool {
        (0..NUM_VMS).all(|v| {
            (0..num_offsets).all(|o| match self.inst[v][o] {
                Inst::Slab { s, .. } => vm_holds_slab(v, s),
                _ => true,
            })
        })
    }

    pub fn scoped_waits(&self) -> bool {
        (0..NUM_SLABS).all(|s| match self.quar[s] {
            None => true,
            Some(waits) => {
                (0..NUM_VMS).all(|v| waits[v].is_none() || (self.staged[s] & (1u8 << v)) != 0)
            }
        })
    }

    pub fn windows_once(&self) -> bool {
        (0..NUM_PARTS).all(|p| (0..NUM_VMS).all(|v| self.regs[p][v] <= 1))
    }

    pub fn private_within_max(&self, model: PartSlabsModel) -> bool {
        (0..NUM_VMS).all(|v| self.private_count(v, model.num_offsets) <= model.private_max)
    }

    pub fn one_owner(&self) -> bool {
        let slabs_ok = (0..NUM_SLABS).all(|s| match self.owner[s] {
            SlabOwner::Free => self.quar[s].is_none(),
            SlabOwner::Quarantined => self.quar[s].is_some(),
            SlabOwner::Part(p) => self.slot[p as usize] == Slot::Present(s as u8),
            SlabOwner::Token(e) => match self.ev[e as usize] {
                EvState::Unmap { s: es, p, .. } | EvState::Free { s: es, p } => {
                    es == s as u8 && self.slot[p as usize] == Slot::Evicting { s: s as u8, e }
                }
                EvState::Idle => false,
            },
        });
        let parts_ok = (0..NUM_PARTS).all(|p| match self.slot[p] {
            Slot::Absent => true,
            Slot::Present(s) | Slot::Evicting { s, .. } => {
                matches!(self.owner[s as usize], SlabOwner::Part(_) | SlabOwner::Token(_))
            }
        });
        slabs_ok && parts_ok
    }
}

impl Model for PartSlabsModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State {
            owner: [SlabOwner::Free; NUM_SLABS],
            held: [None; NUM_SLABS],
            slot: [Slot::Absent; NUM_PARTS],
            staged: [0; NUM_SLABS],
            regs: [[0; NUM_VMS]; NUM_PARTS],
            quar: [None; NUM_SLABS],
            ev: [EvState::Idle; MAX_EVICTORS],
            win: [[WinVal::None; MAX_OFFSETS]; NUM_VMS],
            pte: [[PteVal::None; MAX_OFFSETS]; NUM_VMS],
            q: [SmallVec::new(), SmallVec::new()],
            sent: [0; NUM_VMS],
            inst: [[Inst::None; MAX_OFFSETS]; NUM_VMS],
            acked: [0; NUM_VMS],
            wrote: [[0; MAX_OFFSETS]; NUM_VMS],
            vst: [VmState::Running; NUM_VMS],
            cp: [None; NUM_VMS],
            maps: 0,
            writes: 0,
            evictions: 0,
            freezes: 0,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        // DaemonNext: MapReq, Fault
        for v in 0..NUM_VMS {
            let v_u8 = v as u8;
            if s.vst[v] == VmState::Running {
                for o in 0..self.num_offsets {
                    let o_u8 = o as u8;
                    if s.maps < self.max_maps {
                        for p in mappable_parts(v) {
                            actions.push(Action::MapReq { v: v_u8, o: o_u8, x: WinVal::Part(p) });
                        }
                        actions.push(Action::MapReq { v: v_u8, o: o_u8, x: WinVal::None });
                        if self.can.zeros {
                            actions.push(Action::MapReq { v: v_u8, o: o_u8, x: WinVal::Zero });
                        }
                    }
                    if s.inst[v][o] == Inst::None
                        && s.pte[v][o] == PteVal::None
                        && s.cp[v].is_none()
                    {
                        match s.win[v][o] {
                            WinVal::Zero => actions.push(Action::Fault { v: v_u8, o: o_u8 }),
                            WinVal::Part(p) if matches!(s.slot[p as usize], Slot::Present(_)) => {
                                actions.push(Action::Fault { v: v_u8, o: o_u8 });
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        // Fill(p)
        for p in 0..NUM_PARTS {
            if s.slot[p] == Slot::Absent
                && s.owner[p] == SlabOwner::Free
                && (0..NUM_VMS)
                    .any(|v| (0..self.num_offsets).any(|o| s.win[v][o] == WinVal::Part(p as u8)))
            {
                actions.push(Action::Fill(p as u8));
            }
        }

        // EvStart, EvUnmap, EvFree
        for e in 0..self.num_evictors {
            let e_u8 = e as u8;
            match s.ev[e] {
                EvState::Idle => {
                    if s.evictions < self.max_evictions {
                        for p in 0..NUM_PARTS {
                            if matches!(s.slot[p], Slot::Present(_)) {
                                actions.push(Action::EvStart { e: e_u8, p: p as u8 });
                            }
                        }
                    }
                }
                EvState::Unmap { todo, .. } => {
                    if todo == 0 {
                        actions.push(Action::EvUnmapDone(e_u8));
                    } else {
                        for v in 0..NUM_VMS {
                            for o in 0..self.num_offsets {
                                if (todo & (1u8 << (v * 2 + o))) != 0 {
                                    actions.push(Action::EvUnmapOne {
                                        e: e_u8,
                                        v: v as u8,
                                        o: o as u8,
                                    });
                                }
                            }
                        }
                    }
                }
                EvState::Free { .. } => actions.push(Action::EvFree(e_u8)),
            }
        }

        // Release(qe)
        for sl in 0..NUM_SLABS {
            if let Some(waits) = s.quar[sl]
                && (0..NUM_VMS).all(|v| {
                    waits[v].is_none_or(|w_id| s.acked[v] >= w_id || s.vst[v] == VmState::Dead)
                })
            {
                actions.push(Action::Release { s: sl as u8, punch: false });
                if self.can.punch {
                    actions.push(Action::Release { s: sl as u8, punch: true });
                }
            }
        }

        // Kill, LetGo, and VMNext (Receive, Copy, Freeze, Thaw, Write)
        for v in 0..NUM_VMS {
            let v_u8 = v as u8;
            match s.vst[v] {
                VmState::Frozen => {
                    if self.rules.watchdog {
                        actions.push(Action::Kill(v_u8));
                    }
                    if !self.rules.kill_before_let_go {
                        actions.push(Action::LetGo(v_u8));
                    }
                    actions.push(Action::Thaw(v_u8));
                }
                VmState::Running => {
                    if !s.q[v].is_empty() {
                        actions.push(Action::Receive(v_u8));
                    }
                    if s.cp[v].is_some() {
                        actions.push(Action::Copy(v_u8));
                    }
                    if self.can.freeze && s.freezes < self.max_freezes {
                        actions.push(Action::Freeze(v_u8));
                    }
                    if s.writes < self.max_writes && s.cp[v].is_none() {
                        let priv_cnt = s.private_count(v, self.num_offsets);
                        for o in 0..self.num_offsets {
                            match s.inst[v][o] {
                                Inst::Priv { .. } => {
                                    actions.push(Action::Write { v: v_u8, o: o as u8 })
                                }
                                Inst::Slab { .. } | Inst::Zeros if priv_cnt < self.private_max => {
                                    actions.push(Action::Write { v: v_u8, o: o as u8 });
                                }
                                _ => {}
                            }
                        }
                    }
                }
                VmState::Dead => {}
            }
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = last.clone();
        match action {
            Action::MapReq { v, o, x } => {
                let v = v as usize;
                let o_idx = o as usize;
                let old = last.win[v][o_idx];
                let others = |p: u8| {
                    (0..self.num_offsets)
                        .any(|o2| o2 != o_idx && last.win[v][o2] == WinVal::Part(p))
                };
                if let WinVal::Part(op) = old
                    && old != x
                    && !others(op)
                {
                    s.regs[op as usize][v] = 0;
                }
                if let WinVal::Part(xp) = x
                    && !others(xp)
                {
                    s.regs[xp as usize][v] =
                        if self.rules.register_once { 1 } else { s.regs[xp as usize][v] + 1 };
                }
                s.win[v][o_idx] = x;
                s.pte[v][o_idx] = PteVal::None;
                s.send(
                    v,
                    Msg {
                        op: OpKind::Unmap,
                        o,
                        os: 1u8 << o_idx,
                        s: None,
                        p: MsgPart::None,
                        id: 0,
                    },
                );
                s.maps += 1;
            }
            Action::Fault { v, o } => {
                let v = v as usize;
                let o_idx = o as usize;
                match last.win[v][o_idx] {
                    WinVal::Zero => {
                        s.send(
                            v,
                            Msg {
                                op: OpKind::Map,
                                o,
                                os: 1u8 << o_idx,
                                s: None,
                                p: MsgPart::Zero,
                                id: 0,
                            },
                        );
                        s.pte[v][o_idx] = PteVal::Zero;
                    }
                    WinVal::Part(p) => {
                        let Slot::Present(sl) = last.slot[p as usize] else {
                            return None;
                        };
                        let mut around = 0u8;
                        for o2 in 0..self.num_offsets {
                            if last.win[v][o2] == WinVal::Part(p) && last.pte[v][o2] == PteVal::None
                            {
                                around |= 1u8 << o2;
                                s.pte[v][o2] = PteVal::Slab(sl);
                            }
                        }
                        s.send(
                            v,
                            Msg {
                                op: OpKind::Map,
                                o,
                                os: around,
                                s: Some(sl),
                                p: MsgPart::Part(p),
                                id: 0,
                            },
                        );
                        s.staged[sl as usize] |= 1u8 << v;
                    }
                    WinVal::None => return None,
                }
            }
            Action::Fill(p) => {
                let idx = p as usize;
                s.owner[idx] = SlabOwner::Part(p);
                s.held[idx] = Some(p);
                s.slot[idx] = Slot::Present(p);
                s.staged[idx] = 0;
            }
            Action::EvStart { e, p } => {
                let Slot::Present(sl) = last.slot[p as usize] else {
                    return None;
                };
                let mut todo = 0u8;
                for v in 0..NUM_VMS {
                    if last.regs[p as usize][v] > 0 {
                        for o in 0..self.num_offsets {
                            if last.pte[v][o] == PteVal::Slab(sl) {
                                todo |= 1u8 << (v * 2 + o);
                            }
                        }
                    }
                }
                s.slot[p as usize] = Slot::Evicting { s: sl, e };
                s.owner[sl as usize] = SlabOwner::Token(e);
                s.ev[e as usize] = EvState::Unmap { s: sl, p, todo };
                s.evictions += 1;
            }
            Action::EvUnmapDone(e) => {
                let EvState::Unmap { s: sl, p, todo: 0 } = last.ev[e as usize] else {
                    return None;
                };
                s.ev[e as usize] = EvState::Free { s: sl, p };
            }
            Action::EvUnmapOne { e, v, o } => {
                let EvState::Unmap { s: sl, p, todo } = last.ev[e as usize] else {
                    return None;
                };
                let v_idx = v as usize;
                let o_idx = o as usize;
                s.ev[e as usize] =
                    EvState::Unmap { s: sl, p, todo: todo & !(1u8 << (v_idx * 2 + o_idx)) };
                if last.pte[v_idx][o_idx] == PteVal::Slab(sl) && last.vst[v_idx] != VmState::Dead {
                    s.send(
                        v_idx,
                        Msg {
                            op: OpKind::Evict,
                            o,
                            os: 1u8 << o_idx,
                            s: Some(sl),
                            p: MsgPart::Part(p),
                            id: 0,
                        },
                    );
                    s.pte[v_idx][o_idx] = PteVal::None;
                }
            }
            Action::EvFree(e) => {
                let EvState::Free { s: es, .. } = last.ev[e as usize] else {
                    return None;
                };
                let mut freed_mask = 0u8;
                if self.rules.own_tokens {
                    freed_mask = 1u8 << es;
                } else {
                    for sl in 0..NUM_SLABS {
                        if matches!(last.owner[sl], SlabOwner::Token(_)) {
                            freed_mask |= 1u8 << sl;
                        }
                    }
                }
                for sl in 0..NUM_SLABS {
                    if (freed_mask & (1u8 << sl)) != 0 {
                        s.owner[sl] = SlabOwner::Quarantined;
                        let scope = last.scope(*self, sl);
                        let mut waits = [None; NUM_VMS];
                        for v in 0..NUM_VMS {
                            if (scope & (1u8 << v)) != 0 && last.vst[v] != VmState::Dead {
                                waits[v] = Some(last.sent[v]);
                            }
                        }
                        s.quar[sl] = Some(waits);
                    }
                }
                for p in 0..NUM_PARTS {
                    match last.slot[p] {
                        Slot::Present(sl) | Slot::Evicting { s: sl, .. }
                            if (freed_mask & (1u8 << sl)) != 0 =>
                        {
                            s.slot[p] = Slot::Absent;
                        }
                        _ => {}
                    }
                }
                s.ev[e as usize] = EvState::Idle;
            }
            Action::Release { s: sl, punch } => {
                let idx = sl as usize;
                s.quar[idx] = None;
                s.owner[idx] = SlabOwner::Free;
                if punch {
                    s.held[idx] = None;
                }
                s.staged[idx] = 0;
            }
            Action::Kill(v) => {
                let v = v as usize;
                s.vst[v] = VmState::Dead;
                s.inst[v] = [Inst::None; MAX_OFFSETS];
                s.wrote[v] = [0; MAX_OFFSETS];
                s.cp[v] = None;
                s.q[v].clear();
                s.win[v] = [WinVal::None; MAX_OFFSETS];
                s.pte[v] = [PteVal::None; MAX_OFFSETS];
                for p in 0..NUM_PARTS {
                    s.regs[p][v] = 0;
                }
            }
            Action::LetGo(v) => {
                let v = v as usize;
                s.acked[v] = last.sent[v];
                s.q[v].clear();
            }
            Action::Receive(v) => {
                let v = v as usize;
                let m = s.q[v].remove(0);
                match m.op {
                    OpKind::Map => {
                        for o2 in 0..self.num_offsets {
                            if (m.os & (1u8 << o2)) != 0 {
                                if matches!(last.inst[v][o2], Inst::Priv { .. })
                                    && self.rules.maps_keep_private
                                {
                                    continue;
                                }
                                s.inst[v][o2] = match m.p {
                                    MsgPart::Zero => Inst::Zeros,
                                    MsgPart::Part(p) => Inst::Slab { s: m.s?, p },
                                    MsgPart::None => return None,
                                };
                            }
                        }
                    }
                    OpKind::Unmap => {
                        let o = m.o as usize;
                        s.inst[v][o] = Inst::None;
                        s.wrote[v][o] = 0;
                    }
                    OpKind::Evict => {
                        let o = m.o as usize;
                        if !(matches!(last.inst[v][o], Inst::Priv { .. })
                            && self.rules.eviction_keeps_private)
                        {
                            s.inst[v][o] = Inst::None;
                        }
                    }
                }
                s.acked[v] = m.id;
            }
            Action::Write { v, o } => {
                let v = v as usize;
                let o_idx = o as usize;
                let next_w = last.writes + 1;
                s.writes = next_w;
                match last.inst[v][o_idx] {
                    Inst::Slab { s: sl, p } if !self.rules.copy_under_lock => {
                        s.cp[v] = Some(CopyLook { o, s: sl, named: p });
                    }
                    Inst::Slab { s: sl, p } => {
                        s.inst[v][o_idx] =
                            Inst::Priv { base: last.held[sl as usize], named: Some(p), w: next_w };
                        s.wrote[v][o_idx] = next_w;
                    }
                    Inst::Zeros => {
                        s.inst[v][o_idx] = Inst::Priv { base: None, named: None, w: next_w };
                        s.wrote[v][o_idx] = next_w;
                    }
                    Inst::Priv { base, named, .. } => {
                        s.inst[v][o_idx] = Inst::Priv { base, named, w: next_w };
                        s.wrote[v][o_idx] = next_w;
                    }
                    Inst::None => return None,
                }
            }
            Action::Copy(v) => {
                let v = v as usize;
                let c = last.cp[v]?;
                let o_idx = c.o as usize;
                s.inst[v][o_idx] = Inst::Priv {
                    base: last.held[c.s as usize],
                    named: Some(c.named),
                    w: last.writes,
                };
                s.wrote[v][o_idx] = last.writes;
                s.cp[v] = None;
            }
            Action::Freeze(v) => {
                s.vst[v as usize] = VmState::Frozen;
                s.freezes += 1;
            }
            Action::Thaw(v) => {
                s.vst[v as usize] = VmState::Running;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("NoStaleInstall", |m: &Self, s: &State| {
                s.no_stale_install(m.num_offsets)
            }),
            Property::always("NoStaleCopy", |m: &Self, s: &State| s.no_stale_copy(m.num_offsets)),
            Property::always("NoLostWrite", |m: &Self, s: &State| s.no_lost_write(m.num_offsets)),
            Property::always("ArenasHeld", |m: &Self, s: &State| s.arenas_held(m.num_offsets)),
            Property::always("ScopedWaits", |_, s: &State| s.scoped_waits()),
            Property::always("WindowsOnce", |_, s: &State| s.windows_once()),
            Property::always("PrivateWithinMax", |m: &Self, s: &State| s.private_within_max(*m)),
            Property::always("OneOwner", |_, s: &State| s.one_owner()),
        ]
    }
}

pub fn fairness(num_evictors: usize) -> crate::liveness::Fairness<State, Action> {
    let mut f = crate::liveness::Fairness::new()
        .wf(|_, a| matches!(a, Action::Receive(0)))
        .wf(|_, a| matches!(a, Action::Receive(1)))
        .wf(|_, a| matches!(a, Action::Kill(0)))
        .wf(|_, a| matches!(a, Action::Kill(1)))
        .wf(|_, a| matches!(a, Action::Release { .. }));
    for e in 0..num_evictors {
        let e_u8 = e as u8;
        f = f
            .wf(move |_, a| {
                matches!(
                    a,
                    Action::EvUnmapDone(ev) | Action::EvUnmapOne { e: ev, .. } if *ev == e_u8
                )
            })
            .wf(move |_, a| matches!(a, Action::EvFree(ev) if *ev == e_u8));
    }
    f
}

pub fn quarantine_drains_violated(model: PartSlabsModel) -> bool {
    let f = fairness(model.num_evictors);
    let graph = crate::liveness::StateGraph::build(&model, &f);
    (0..NUM_SLABS).any(|s| {
        graph
            .check_leads_to(
                move |st| st.owner[s] == SlabOwner::Quarantined,
                move |st| st.owner[s] == SlabOwner::Free,
            )
            .violated
    })
}

pub fn run_all(threads: usize) {
    use crate::check::{check_intact, check_mutation, check_reaches};

    let (unique, _) = check_intact(PartSlabsModel::DEFAULT, threads);
    assert_eq!(unique, 453_468);

    let (around, _) = check_intact(PartSlabsModel::AROUND, threads);
    assert_eq!(around, 248_274);

    // Safety mutations.
    check_mutation(
        "part-slabs/NoOwnTokens",
        PartSlabsModel {
            rules: Rules { own_tokens: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "NoStaleInstall",
        |m, s| s.no_stale_install(m.num_offsets),
        threads,
    );
    check_mutation(
        "part-slabs/NoWaitsForStaged",
        PartSlabsModel {
            rules: Rules { waits_for_staged: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "NoStaleInstall",
        |m, s| s.no_stale_install(m.num_offsets),
        threads,
    );
    check_mutation(
        "part-slabs/NoScopedWaits",
        PartSlabsModel {
            rules: Rules { scoped_waits: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "ScopedWaits",
        |_, s| s.scoped_waits(),
        threads,
    );
    check_mutation(
        "part-slabs/NoKillBeforeLetGo",
        PartSlabsModel {
            rules: Rules { kill_before_let_go: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "NoStaleInstall",
        |m, s| s.no_stale_install(m.num_offsets),
        threads,
    );
    check_mutation(
        "part-slabs/NoCopyUnderLock",
        PartSlabsModel {
            rules: Rules { copy_under_lock: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "NoStaleCopy",
        |m, s| s.no_stale_copy(m.num_offsets),
        threads,
    );
    check_mutation(
        "part-slabs/NoEvictionKeepsPrivate",
        PartSlabsModel {
            rules: Rules { eviction_keeps_private: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "NoLostWrite",
        |m, s| s.no_lost_write(m.num_offsets),
        threads,
    );
    check_mutation(
        "part-slabs/NoMapsKeepPrivate",
        PartSlabsModel {
            num_evictors: 1,
            num_offsets: 2,
            max_maps: 2,
            max_writes: 1,
            max_evictions: 1,
            max_freezes: 0,
            can: CanFlags { zeros: false, freeze: false, punch: true },
            rules: Rules { maps_keep_private: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "NoLostWrite",
        |m, s| s.no_lost_write(m.num_offsets),
        threads,
    );
    check_mutation(
        "part-slabs/NoRegisterOnce",
        PartSlabsModel {
            rules: Rules { register_once: false, ..Rules::ALL },
            ..PartSlabsModel::DEFAULT
        },
        "WindowsOnce",
        |_, s| s.windows_once(),
        threads,
    );

    // Reachability witnesses for every rule and major lifecycle transition.
    check_reaches(
        "part-slabs/ReachesOwnTokensConcurrentEvict",
        PartSlabsModel::DEFAULT,
        "ReachesOwnTokensConcurrentEvict",
        |_, s| {
            s.evictions == 2
                && (0..NUM_SLABS).any(|sl| s.owner[sl] == SlabOwner::Quarantined)
                && (0..NUM_SLABS).any(|sl| {
                    matches!(
                        s.owner[sl],
                        SlabOwner::Token(e)
                            if matches!(
                                s.ev[e as usize],
                                EvState::Unmap { s: es, todo, .. } if es == sl as u8 && todo != 0
                            )
                    )
                })
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesWaitsForStagedPublicSlab",
        PartSlabsModel::DEFAULT,
        "ReachesWaitsForStagedPublicSlab",
        |_, s| {
            s.owner[2] == SlabOwner::Quarantined
                && s.staged[2] == 0b11
                && matches!(s.quar[2], Some([Some(_), Some(_)]))
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesScopedWaitsDrainWhileOtherFrozen",
        PartSlabsModel::DEFAULT,
        "ReachesScopedWaitsDrainWhileOtherFrozen",
        |_, s| {
            s.vst[0] == VmState::Frozen
                && s.win[0][0] == WinVal::None
                && s.win[1][0] == WinVal::Part(1)
                && s.evictions > 0
                && s.owner[1] == SlabOwner::Free
                && s.slot[1] == Slot::Absent
                && s.held[1].is_none()
                && s.acked[1] > 0
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesFrozenVmBlocksQuarantine",
        PartSlabsModel::DEFAULT,
        "ReachesFrozenVmBlocksQuarantine",
        |_, s| {
            (0..NUM_VMS).any(|v| {
                s.vst[v] == VmState::Frozen
                    && (0..NUM_SLABS).any(|sl| {
                        s.owner[sl] == SlabOwner::Quarantined
                            && s.quar[sl].is_some_and(|w| w[v].is_some_and(|id| s.acked[v] < id))
                    })
            })
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesDeadVmReleasesQuarantine",
        PartSlabsModel::DEFAULT,
        "ReachesDeadVmReleasesQuarantine",
        |_, s| {
            s.evictions > 0
                && (0..NUM_VMS).any(|v| {
                    s.vst[v] == VmState::Dead
                        && s.acked[v] < s.sent[v]
                        && s.owner[v] == SlabOwner::Free
                        && s.quar[v].is_none()
                        && s.held[v].is_none()
                })
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesThawDrainsQuarantine",
        PartSlabsModel::DEFAULT,
        "ReachesThawDrainsQuarantine",
        |_, s| {
            s.freezes > 0
                && s.evictions > 0
                && s.vst == [VmState::Running; NUM_VMS]
                && s.win[0][0] == WinVal::Part(0)
                && s.acked[0] == s.sent[0]
                && s.acked[0] > 0
                && s.owner[0] == SlabOwner::Free
                && s.quar[0].is_none()
                && s.held[0].is_none()
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesCopyUnderLockWrite",
        PartSlabsModel::DEFAULT,
        "ReachesCopyUnderLockWrite",
        |_, s| {
            matches!(
                s.inst[0][0],
                Inst::Priv { base: Some(0), named: Some(0), w } if w > 0 && s.wrote[0][0] == w
            )
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesZeroPageWrite",
        PartSlabsModel::DEFAULT,
        "ReachesZeroPageWrite",
        |_, s| {
            matches!(
                s.inst[0][0],
                Inst::Priv { base: None, named: None, w } if w > 0 && s.wrote[0][0] == w
            )
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesEvictionKeepsPrivate",
        PartSlabsModel::DEFAULT,
        "ReachesEvictionKeepsPrivate",
        |_, s| {
            s.evictions > 0
                && s.owner[0] == SlabOwner::Free
                && s.held[0].is_none()
                && s.slot[0] == Slot::Absent
                && s.q[0].is_empty()
                && s.acked[0] == s.sent[0]
                && matches!(
                    s.inst[0][0],
                    Inst::Priv { base: Some(0), named: Some(0), w } if w > 0 && s.wrote[0][0] == w
                )
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesUnmapClearsPrivate",
        PartSlabsModel::DEFAULT,
        "ReachesUnmapClearsPrivate",
        |_, s| {
            s.writes > 0
                && s.vst == [VmState::Running; NUM_VMS]
                && s.inst[0][0] == Inst::None
                && s.inst[1][0] == Inst::None
                && s.wrote[0][0] == 0
                && s.wrote[1][0] == 0
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesMapsKeepPrivate",
        PartSlabsModel::AROUND,
        "ReachesMapsKeepPrivate",
        |_, s| {
            s.evictions > 0
                && s.slot[0] == Slot::Present(0)
                && s.q[0].is_empty()
                && s.acked[0] == s.sent[0]
                && matches!(
                    s.inst[0][0],
                    Inst::Priv { base: Some(0), named: Some(0), w } if w > 0 && s.wrote[0][0] == w
                )
                && s.inst[0][1] == Inst::Slab { s: 0, p: 0 }
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesRegisterOnceRemap",
        PartSlabsModel::DEFAULT,
        "ReachesRegisterOnceRemap",
        |_, s| {
            s.maps == 2
                && s.evictions == 0
                && s.sent[0] == 3
                && s.win[0][0] == WinVal::Part(0)
                && s.staged[0] == 0b01
                && s.pte[0][0] == PteVal::None
                && s.regs[0][0] == 1
        },
        threads,
    );
    check_reaches(
        "part-slabs/ReachesSlabReuseAfterRelease",
        PartSlabsModel::DEFAULT,
        "ReachesSlabReuseAfterRelease",
        |_, s| {
            s.maps == 1
                && s.sent[1] == 0
                && s.sent[0] >= 4
                && s.evictions > 0
                && s.win[0][0] == WinVal::Part(0)
                && s.slot[0] == Slot::Present(0)
                && s.inst[0][0] == Inst::Slab { s: 0, p: 0 }
        },
        threads,
    );

    // Liveness (PartSlabsLive.cfg) and NoWatchdog.cfg.
    assert!(
        !quarantine_drains_violated(PartSlabsModel::DEFAULT),
        "PartSlabsLive QuarantineDrains must hold"
    );
    let no_watchdog = PartSlabsModel {
        num_evictors: 1,
        num_offsets: 1,
        private_max: 1,
        max_maps: 2,
        max_writes: 0,
        max_evictions: 2,
        max_freezes: 1,
        can: CanFlags { zeros: false, freeze: true, punch: false },
        rules: Rules { watchdog: false, ..Rules::ALL },
    };
    assert!(quarantine_drains_violated(no_watchdog), "NoWatchdog must violate QuarantineDrains");

    // Wide intact model (`PartSlabsWide.cfg`).
    let (wide_unique, _) = crate::check::check_intact(PartSlabsModel::WIDE, threads);
    assert_eq!(wide_unique, 99_232_582);
}
