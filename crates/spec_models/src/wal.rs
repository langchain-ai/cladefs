// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/wal/Wal.tla`.

use stateright::{Model, Property};

pub const NUM_HOSTS: usize = 2;
pub const NUM_WALS: usize = 2;
const ALL_WALS_MASK: u8 = (1u8 << NUM_WALS) - 1;

#[inline]
const fn idx(id: u8) -> usize {
    (id - 1) as usize
}

#[inline]
const fn wal_bit(w: u8) -> u8 {
    1u8 << (w - 1)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub cas_before_ack: bool,
    pub refuse_foreign_wal: bool,
    pub preserve_wal_on_take: bool,
    pub detach_waits_in_flight: bool,
    pub local_clean_waits_cold_ack: bool,
    pub keep_dir_while_attached: bool,
    pub replay_only_if_head_matches: bool,
    pub fast_shutdown_preserves_head_wal: bool,
    pub fast_shutdown_only_wal: bool,
    pub coalesce_covers_punched: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        cas_before_ack: true,
        refuse_foreign_wal: true,
        preserve_wal_on_take: true,
        detach_waits_in_flight: true,
        local_clean_waits_cold_ack: true,
        keep_dir_while_attached: true,
        replay_only_if_head_matches: true,
        fast_shutdown_preserves_head_wal: true,
        fast_shutdown_only_wal: true,
        coalesce_covers_punched: true,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct WalModel {
    pub max_commits: u8,
    pub max_crashes: u8,
    pub rules: Rules,
}

impl WalModel {
    pub const DEFAULT: Self = Self { max_commits: 2, max_crashes: 2, rules: Rules::ALL };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CtrlState {
    Detached,
    Attaching,
    Attached,
    Detaching,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Level {
    Wal,
    Ordered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    /// Bitmask of mounted WalVolumes (bit `w - 1` for `w in 1..=NUM_WALS`) per host.
    pub host_wals: [u8; NUM_HOSTS],
    /// Host currently holding `<C>head` (`0` = closed/crashed, `1..=NUM_HOSTS`).
    pub head_owner: u8,
    /// Specific WalVolume on `head_owner` bound to the open cell (`0` = none, `1..=NUM_WALS`).
    pub owner_wal: u8,
    /// `<C>head.wal` in object storage (`0` = none, `1..=NUM_WALS`).
    pub head_wal: u8,
    /// `true` while background boot drainer holds the cell in `keep_draining`.
    pub drainer_active: bool,
    /// Highest commit acknowledged in cold object storage (`0..=max_commits`).
    pub cold: u8,
    /// Whether `cell_dir` exists on volume `w` (indexed by `w - 1`).
    pub vol_dir: [bool; NUM_WALS],
    /// Highest commit durably synced in `cell_dir` on volume `w`.
    pub vol_commits: [u8; NUM_WALS],
    /// Durable local-punch floor (`punched_through_commit`) on volume `w`.
    pub vol_punched: [u8; NUM_WALS],
    /// Committed in-memory state on host `h` (wiped on crash/fast shutdown).
    pub local_log: [u8; NUM_HOSTS],
    /// 4-state `VolumeHeadAttachment` on `head_owner`.
    pub ctrl_state: CtrlState,
    /// Whether a `VolumeCommitGuard` is active on `head_owner`.
    pub in_flight: bool,
    /// Commit seq currently being synced locally (`0..=max_commits`).
    pub append_seq: u8,
    /// Whether `append_seq` is synced to `cell_dir` on `owner_wal`.
    pub local_synced: bool,
    /// `VolumeHeadAttachment.max_wal_commit` on `head_owner`.
    pub max_wal: u8,
    /// Highest commit acknowledged to guest.
    pub acked: u8,
    /// Operator explicitly ran `force_drop_wal`.
    pub forced: bool,
    /// Stale pre-CAS or force-dropped local commit resurrected.
    pub resurrected: bool,
    /// Coalesced cold upload stopped before `vol_punched`.
    pub corrupted: bool,
    /// Reachability witness: volume moved to a different host and drained.
    pub reattached: bool,
    /// Reachability witness: host owning >=2 volumes recovered cell from one.
    pub multi_wal_served: bool,
    /// Witness that `DrainMode::Wal` exited with un-uploaded acked commits.
    pub fast_shutdown_done: bool,
    /// Reachability witness: recovered after `DrainMode::Wal` fast shutdown.
    pub fast_shutdown_recovered: bool,
    /// Reachability witness: foreground VM adopted drainer-held cell in place.
    pub adopted: bool,
    /// Reachability witness: local hole-punching + coalesced cold upload.
    pub punched_coalesced: bool,
    /// Number of crashes so far (`0..=max_crashes`).
    pub crashes: u8,
    /// The cell's fsync level (`Fsync::Wal` / `Fsync::Ordered`).
    pub level: Level,
    /// Reachability witness: `Fsync::Ordered` cell drained with acked commits.
    pub ordered_drained: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    UnmountWal { h: u8, w: u8 },
    MountWal { h: u8, w: u8 },
    Take { h: u8, w: u8, as_drainer: bool },
    AdoptDraining,
    ForceDropTake { h: u8, w: u8 },
    BeginWalCommit,
    SyncLocalCommit,
    StartAttachCas,
    FinishAttachCas,
    AckWalCommit,
    OrderedCommit,
    PunchLocal,
    ColdAck(u8),
    StartDetachCas,
    FinishDetachCas,
    CleanLocalFiles,
    FastShutdown,
    CleanClose,
    Crash,
}

impl State {
    fn init(level: Level) -> Self {
        Self {
            host_wals: [wal_bit(1), wal_bit(2)],
            head_owner: 0,
            owner_wal: 0,
            head_wal: 0,
            drainer_active: false,
            cold: 0,
            vol_dir: [false; NUM_WALS],
            vol_commits: [0; NUM_WALS],
            vol_punched: [0; NUM_WALS],
            local_log: [0; NUM_HOSTS],
            ctrl_state: CtrlState::Detached,
            in_flight: false,
            append_seq: 0,
            local_synced: false,
            max_wal: 0,
            acked: 0,
            forced: false,
            resurrected: false,
            corrupted: false,
            reattached: false,
            multi_wal_served: false,
            fast_shutdown_done: false,
            fast_shutdown_recovered: false,
            adopted: false,
            punched_coalesced: false,
            crashes: 0,
            level,
            ordered_drained: false,
        }
    }

    #[inline]
    fn has_wal(&self, h: u8, w: u8) -> bool {
        (self.host_wals[idx(h)] & wal_bit(w)) != 0
    }

    #[inline]
    fn wal_count(&self, h: u8) -> u32 {
        self.host_wals[idx(h)].count_ones()
    }

    #[inline]
    fn vol_dir(&self, w: u8) -> bool {
        self.vol_dir[idx(w)]
    }

    #[inline]
    fn vol_commits(&self, w: u8) -> u8 {
        self.vol_commits[idx(w)]
    }

    #[inline]
    fn vol_punched(&self, w: u8) -> u8 {
        self.vol_punched[idx(w)]
    }

    #[inline]
    fn local_log(&self, h: u8) -> u8 {
        self.local_log[idx(h)]
    }

    pub fn type_ok(&self, model: &WalModel) -> bool {
        self.host_wals.iter().all(|&m| (m & !ALL_WALS_MASK) == 0)
            && self.head_owner <= NUM_HOSTS as u8
            && self.owner_wal <= NUM_WALS as u8
            && ((self.head_owner == 0) == (self.owner_wal == 0))
            && (self.head_owner == 0 || self.has_wal(self.head_owner, self.owner_wal))
            && self.head_wal <= NUM_WALS as u8
            && (!self.drainer_active || self.head_owner != 0)
            && self.cold <= model.max_commits
            && self.vol_commits.iter().all(|&c| c <= model.max_commits)
            && self.vol_punched.iter().all(|&p| p <= model.max_commits)
            && (0..NUM_WALS).all(|i| self.vol_punched[i] <= self.vol_commits[i])
            && self.local_log.iter().all(|&l| l <= model.max_commits)
            && self.append_seq <= model.max_commits
            && self.max_wal <= model.max_commits
            && self.acked <= model.max_commits
            && self.crashes <= model.max_crashes
    }

    pub fn wal_exclusivity(&self) -> bool {
        for h1 in 0..NUM_HOSTS {
            for h2 in (h1 + 1)..NUM_HOSTS {
                if (self.host_wals[h1] & self.host_wals[h2]) != 0 {
                    return false;
                }
            }
        }
        true
    }

    pub fn acked_never_lost(&self) -> bool {
        if self.forced || (self.level != Level::Wal && self.crashes != 0) {
            return true;
        }
        let wal_durable = !(self.acked > self.cold
            && (self.level == Level::Wal || self.head_owner == 0))
            || (self.head_wal != 0
                && self.vol_dir(self.head_wal)
                && self.vol_commits(self.head_wal) >= self.acked);
        let owner_holds = self.head_owner == 0 || self.local_log(self.head_owner) >= self.acked;
        wal_durable && owner_holds
    }

    pub fn no_phantom_resurrection(&self) -> bool {
        !self.resurrected
    }

    pub fn wal_presence_invariant(&self) -> bool {
        self.head_wal == 0 || self.vol_dir(self.head_wal)
    }

    pub fn no_punched_corruption(&self) -> bool {
        !self.corrupted
    }

    pub fn reaches_attach_and_detach(&self, model: &WalModel) -> bool {
        self.level == Level::Wal
            && self.acked == model.max_commits
            && self.cold == model.max_commits
            && self.head_wal == 0
            && !self.vol_dir(1)
    }

    pub fn reaches_reattach_drain(&self) -> bool {
        self.reattached
    }

    pub fn reaches_force_drop(&self) -> bool {
        self.forced && self.head_wal == 0 && self.head_owner != 0
    }

    pub fn reaches_multi_wal_host(&self) -> bool {
        self.multi_wal_served
    }

    pub fn reaches_fast_shutdown_recovery(&self) -> bool {
        self.fast_shutdown_recovered
    }

    pub fn reaches_drainer_adoption(&self) -> bool {
        self.adopted
    }

    pub fn reaches_punch_and_coalesce(&self) -> bool {
        self.punched_coalesced
    }

    pub fn reaches_ordered_drain(&self) -> bool {
        self.ordered_drained
    }
}

impl Model for WalModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![State::init(Level::Wal), State::init(Level::Ordered)]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        // UnmountWal(h, w)
        for h in 1..=(NUM_HOSTS as u8) {
            for w in 1..=(NUM_WALS as u8) {
                if s.has_wal(h, w) && !(s.head_owner == h && s.owner_wal == w) {
                    actions.push(Action::UnmountWal { h, w });
                }
            }
        }

        // MountWal(h, w)
        for w in 1..=(NUM_WALS as u8) {
            let unmounted = (1..=(NUM_HOSTS as u8)).all(|other| !s.has_wal(other, w));
            if unmounted {
                for h in 1..=(NUM_HOSTS as u8) {
                    actions.push(Action::MountWal { h, w });
                }
            }
        }

        // Take(h, w, as_drainer) and ForceDropTake(h, w)
        if s.head_owner == 0 {
            for h in 1..=(NUM_HOSTS as u8) {
                for w in 1..=(NUM_WALS as u8) {
                    if !s.has_wal(h, w) {
                        continue;
                    }
                    let can_take =
                        !self.rules.refuse_foreign_wal || s.head_wal == 0 || s.head_wal == w;
                    if can_take {
                        actions.push(Action::Take { h, w, as_drainer: false });
                        if s.level == Level::Wal
                            && s.vol_dir(w)
                            && (s.head_wal == w || s.vol_commits(w) > s.cold)
                        {
                            actions.push(Action::Take { h, w, as_drainer: true });
                        }
                    }
                    if s.head_wal != 0 && !s.has_wal(h, s.head_wal) {
                        actions.push(Action::ForceDropTake { h, w });
                    }
                }
            }
        }

        if s.head_owner != 0 {
            let h = s.head_owner;
            let w = s.owner_wal;

            // AdoptDraining
            if s.drainer_active {
                actions.push(Action::AdoptDraining);
            }

            // BeginWalCommit
            if s.level == Level::Wal
                && !s.drainer_active
                && !s.in_flight
                && s.local_log(h) < self.max_commits
            {
                actions.push(Action::BeginWalCommit);
            }

            // SyncLocalCommit
            if s.in_flight && !s.local_synced {
                actions.push(Action::SyncLocalCommit);
            }

            // StartAttachCas
            if s.in_flight
                && s.local_synced
                && s.ctrl_state == CtrlState::Detached
                && s.cold < s.append_seq
            {
                actions.push(Action::StartAttachCas);
            }

            // FinishAttachCas
            if s.ctrl_state == CtrlState::Attaching {
                actions.push(Action::FinishAttachCas);
            }

            // AckWalCommit
            if s.in_flight
                && s.local_synced
                && (!self.rules.cas_before_ack
                    || s.ctrl_state == CtrlState::Attached
                    || s.cold >= s.append_seq)
            {
                actions.push(Action::AckWalCommit);
            }

            // OrderedCommit
            if s.level == Level::Ordered && !s.drainer_active && s.local_log(h) < self.max_commits {
                actions.push(Action::OrderedCommit);
            }

            // PunchLocal
            if s.vol_commits(w) > s.cold + 1 && s.vol_punched(w) < s.vol_commits(w) {
                actions.push(Action::PunchLocal);
            }

            // ColdAck(end_seq)
            let punched_active = s.vol_punched(w) > s.cold;
            let end = s.vol_commits(w).min(self.max_commits);
            if s.cold < end {
                for end_seq in (s.cold + 1)..=end {
                    if !self.rules.coalesce_covers_punched
                        || !punched_active
                        || end_seq >= s.vol_punched(w)
                    {
                        actions.push(Action::ColdAck(end_seq));
                    }
                }
            }

            // StartDetachCas
            if s.ctrl_state == CtrlState::Attached
                && (!self.rules.detach_waits_in_flight || (!s.in_flight && s.cold >= s.max_wal))
            {
                actions.push(Action::StartDetachCas);
            }

            // FinishDetachCas
            if s.ctrl_state == CtrlState::Detaching {
                actions.push(Action::FinishDetachCas);
            }

            // CleanLocalFiles
            let pinned = s.ctrl_state != CtrlState::Detached || s.head_wal == w;
            let can_drop_commits =
                !self.rules.local_clean_waits_cold_ack && s.vol_commits(w) > s.cold;
            let can_remove_dir = (!self.rules.keep_dir_while_attached || !pinned)
                && s.cold >= s.vol_commits(w)
                && s.vol_dir(w);
            if can_drop_commits || can_remove_dir {
                actions.push(Action::CleanLocalFiles);
            }

            // FastShutdown
            if !s.in_flight && (!self.rules.fast_shutdown_only_wal || s.level == Level::Wal) {
                actions.push(Action::FastShutdown);
            }

            // CleanClose
            if !s.in_flight
                && s.cold >= s.local_log(h)
                && s.ctrl_state == CtrlState::Detached
                && s.head_wal == 0
            {
                actions.push(Action::CleanClose);
            }

            // Crash
            if s.crashes < self.max_crashes {
                actions.push(Action::Crash);
            }
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = *last;
        match action {
            Action::UnmountWal { h, w } => {
                s.host_wals[idx(h)] &= !wal_bit(w);
            }
            Action::MountWal { h, w } => {
                s.host_wals[idx(h)] |= wal_bit(w);
            }
            Action::Take { h, w, as_drainer } => {
                let should_replay =
                    if last.level == Level::Wal && self.rules.replay_only_if_head_matches {
                        last.head_wal == w && last.vol_dir(w)
                    } else {
                        last.vol_dir(w) && last.vol_commits(w) > last.cold
                    };
                let replayed_max = if should_replay { last.vol_commits(w) } else { 0 };
                let new_local = replayed_max.max(last.cold);
                let new_head_wal = if self.rules.preserve_wal_on_take { last.head_wal } else { 0 };
                let stale_replayed = last.level == Level::Wal
                    && should_replay
                    && last.head_wal == 0
                    && replayed_max > last.cold;
                let new_vol_commits = if last.head_wal == 0 && !should_replay {
                    last.cold
                } else {
                    last.vol_commits(w)
                };
                let new_vol_punched = if last.head_wal == 0 && !should_replay {
                    0
                } else {
                    last.vol_punched(w).min(new_vol_commits)
                };

                s.head_owner = h;
                s.owner_wal = w;
                s.head_wal = new_head_wal;
                s.drainer_active = as_drainer;
                s.vol_dir[idx(w)] = true;
                s.vol_commits[idx(w)] = new_vol_commits;
                s.vol_punched[idx(w)] = new_vol_punched;
                s.local_log[idx(h)] = new_local;
                s.ctrl_state =
                    if new_head_wal != 0 { CtrlState::Attached } else { CtrlState::Detached };
                s.max_wal = if new_head_wal != 0 { new_local } else { 0 };
                s.in_flight = false;
                s.append_seq = 0;
                s.local_synced = false;
                s.resurrected = last.resurrected || stale_replayed;
                s.multi_wal_served = last.multi_wal_served
                    || (last.wal_count(h) > 1 && last.head_wal == w && last.vol_dir(w));
                s.fast_shutdown_recovered = last.fast_shutdown_recovered
                    || (last.fast_shutdown_done
                        && last.head_wal == w
                        && should_replay
                        && last.acked > last.cold
                        && new_local >= last.acked);
            }
            Action::AdoptDraining => {
                s.drainer_active = false;
                s.adopted = true;
            }
            Action::ForceDropTake { h, w } => {
                s.head_owner = h;
                s.owner_wal = w;
                s.head_wal = 0;
                s.drainer_active = false;
                s.vol_dir[idx(w)] = true;
                s.vol_commits[idx(w)] = last.cold;
                s.vol_punched[idx(w)] = 0;
                s.local_log[idx(h)] = last.cold;
                s.ctrl_state = CtrlState::Detached;
                s.max_wal = 0;
                s.in_flight = false;
                s.append_seq = 0;
                s.local_synced = false;
                s.forced = true;
            }
            Action::BeginWalCommit => {
                let h = last.head_owner;
                let next = last.local_log(h) + 1;
                s.local_log[idx(h)] = next;
                s.in_flight = true;
                s.append_seq = next;
                s.local_synced = false;
            }
            Action::SyncLocalCommit => {
                let w = last.owner_wal;
                s.vol_dir[idx(w)] = true;
                s.vol_commits[idx(w)] = last.vol_commits(w).max(last.append_seq);
                s.local_synced = true;
            }
            Action::StartAttachCas => {
                s.ctrl_state = CtrlState::Attaching;
                s.max_wal = last.max_wal.max(last.append_seq);
            }
            Action::FinishAttachCas => {
                s.head_wal = last.owner_wal;
                s.ctrl_state = CtrlState::Attached;
            }
            Action::AckWalCommit => {
                s.max_wal = last.max_wal.max(last.append_seq);
                s.acked = last.acked.max(last.append_seq);
                s.in_flight = false;
                s.append_seq = 0;
                s.local_synced = false;
            }
            Action::OrderedCommit => {
                let h = last.head_owner;
                let w = last.owner_wal;
                let next = last.local_log(h) + 1;
                s.local_log[idx(h)] = next;
                s.vol_dir[idx(w)] = true;
                s.vol_commits[idx(w)] = last.vol_commits(w).max(next);
                s.acked = next;
            }
            Action::PunchLocal => {
                let w = last.owner_wal;
                s.vol_punched[idx(w)] = last.vol_commits(w);
            }
            Action::ColdAck(end_seq) => {
                let w = last.owner_wal;
                let punched_active = last.vol_punched(w) > last.cold;
                s.cold = end_seq;
                s.corrupted = last.corrupted || (punched_active && end_seq < last.vol_punched(w));
                if last.vol_punched(w) > 0 && end_seq >= last.vol_punched(w) {
                    s.vol_punched[idx(w)] = 0;
                }
                s.punched_coalesced =
                    last.punched_coalesced || (punched_active && end_seq >= last.vol_punched(w));
            }
            Action::StartDetachCas => {
                s.ctrl_state = CtrlState::Detaching;
            }
            Action::FinishDetachCas => {
                s.head_wal = 0;
                s.ctrl_state = CtrlState::Detached;
                s.reattached = last.reattached
                    || (last.head_owner == 2 && last.owner_wal == 1 && last.cold > 0);
            }
            Action::CleanLocalFiles => {
                let w = last.owner_wal;
                let pinned = last.ctrl_state != CtrlState::Detached || last.head_wal == w;
                let can_drop_commits =
                    !self.rules.local_clean_waits_cold_ack && last.vol_commits(w) > last.cold;
                let can_remove_dir = (!self.rules.keep_dir_while_attached || !pinned)
                    && last.cold >= last.vol_commits(w)
                    && last.vol_dir(w);
                if can_drop_commits {
                    s.vol_commits[idx(w)] = last.cold;
                    s.vol_punched[idx(w)] = 0;
                }
                if can_remove_dir {
                    s.vol_dir[idx(w)] = false;
                }
            }
            Action::FastShutdown => {
                let h = last.head_owner;
                let w = last.owner_wal;
                let next_head_wal =
                    if self.rules.fast_shutdown_preserves_head_wal { last.head_wal } else { 0 };
                s.head_owner = 0;
                s.owner_wal = 0;
                s.head_wal = next_head_wal;
                s.drainer_active = false;
                s.local_log[idx(h)] = 0;
                s.ctrl_state = CtrlState::Detached;
                s.max_wal = 0;
                s.fast_shutdown_done =
                    last.fast_shutdown_done || (last.acked > last.cold && last.head_wal == w);
            }
            Action::CleanClose => {
                s.head_owner = 0;
                s.owner_wal = 0;
                s.drainer_active = false;
                s.ordered_drained =
                    last.ordered_drained || (last.level == Level::Ordered && last.acked > 0);
            }
            Action::Crash => {
                let h = last.head_owner;
                s.crashes = last.crashes + 1;
                s.head_owner = 0;
                s.owner_wal = 0;
                s.drainer_active = false;
                s.local_log[idx(h)] = 0;
                s.ctrl_state = CtrlState::Detached;
                s.in_flight = false;
                s.append_seq = 0;
                s.local_synced = false;
                s.max_wal = 0;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("TypeOK", |m: &Self, s: &State| s.type_ok(m)),
            Property::always("WalExclusivity", |_, s: &State| s.wal_exclusivity()),
            Property::always("AckedNeverLost", |_, s: &State| s.acked_never_lost()),
            Property::always("NoPhantomResurrection", |_, s: &State| s.no_phantom_resurrection()),
            Property::always("WalPresenceInvariant", |_, s: &State| s.wal_presence_invariant()),
            Property::always("NoPunchedCorruption", |_, s: &State| s.no_punched_corruption()),
        ]
    }
}

pub fn run_all(threads: usize) {
    // Intact Wal.cfg
    let (unique, _) = crate::check::check_intact(WalModel::DEFAULT, threads);
    assert_eq!(unique, 1_686_885);

    // Mutations: specs/wal/mutations/No*.cfg
    let mutations: &[(&str, WalModel, &'static str, fn(&WalModel, &State) -> bool)] = &[
        (
            "NoCasBeforeAck",
            WalModel {
                max_commits: 1,
                max_crashes: 1,
                rules: Rules { cas_before_ack: false, ..Rules::ALL },
            },
            "AckedNeverLost",
            |_, s| s.acked_never_lost(),
        ),
        (
            "NoCoalesceCoversPunched",
            WalModel {
                max_commits: 2,
                max_crashes: 0,
                rules: Rules { coalesce_covers_punched: false, ..Rules::ALL },
            },
            "NoPunchedCorruption",
            |_, s| s.no_punched_corruption(),
        ),
        (
            "NoDetachWaitsInFlight",
            WalModel {
                max_commits: 1,
                max_crashes: 0,
                rules: Rules { detach_waits_in_flight: false, ..Rules::ALL },
            },
            "AckedNeverLost",
            |_, s| s.acked_never_lost(),
        ),
        (
            "NoFastShutdownOnlyWal",
            WalModel {
                max_commits: 1,
                max_crashes: 0,
                rules: Rules { fast_shutdown_only_wal: false, ..Rules::ALL },
            },
            "AckedNeverLost",
            |_, s| s.acked_never_lost(),
        ),
        (
            "NoFastShutdownPreservesHeadWal",
            WalModel {
                max_commits: 1,
                max_crashes: 0,
                rules: Rules { fast_shutdown_preserves_head_wal: false, ..Rules::ALL },
            },
            "AckedNeverLost",
            |_, s| s.acked_never_lost(),
        ),
        (
            "NoKeepDirWhileAttached",
            WalModel {
                max_commits: 1,
                max_crashes: 0,
                rules: Rules { keep_dir_while_attached: false, ..Rules::ALL },
            },
            "WalPresenceInvariant",
            |_, s| s.wal_presence_invariant(),
        ),
        (
            "NoLocalCleanWaitsColdAck",
            WalModel {
                max_commits: 1,
                max_crashes: 0,
                rules: Rules { local_clean_waits_cold_ack: false, ..Rules::ALL },
            },
            "AckedNeverLost",
            |_, s| s.acked_never_lost(),
        ),
        (
            "NoPreserveWalOnTake",
            WalModel {
                max_commits: 1,
                max_crashes: 1,
                rules: Rules { preserve_wal_on_take: false, ..Rules::ALL },
            },
            "AckedNeverLost",
            |_, s| s.acked_never_lost(),
        ),
        (
            "NoRefuseForeignWal",
            WalModel {
                max_commits: 1,
                max_crashes: 1,
                rules: Rules { refuse_foreign_wal: false, ..Rules::ALL },
            },
            "AckedNeverLost",
            |_, s| s.acked_never_lost(),
        ),
        (
            "NoReplayOnlyIfHeadMatches",
            WalModel {
                max_commits: 1,
                max_crashes: 1,
                rules: Rules { replay_only_if_head_matches: false, ..Rules::ALL },
            },
            "NoPhantomResurrection",
            |_, s| s.no_phantom_resurrection(),
        ),
    ];

    for &(label, model, expected_invariant, invariant) in mutations {
        crate::check::check_mutation(label, model, expected_invariant, invariant, threads);
    }

    // Reachability witnesses: specs/wal/mutations/Reaches*.cfg
    let reaches: &[(&str, WalModel, &'static str, fn(&WalModel, &State) -> bool)] = &[
        (
            "ReachesAttachAndDetach",
            WalModel { max_commits: 1, max_crashes: 0, rules: Rules::ALL },
            "FullAttachDetachReclaim",
            |m, s| s.reaches_attach_and_detach(m),
        ),
        (
            "ReachesDrainerAdoption",
            WalModel { max_commits: 1, max_crashes: 1, rules: Rules::ALL },
            "DrainerAdoption",
            |_, s| s.reaches_drainer_adoption(),
        ),
        (
            "ReachesFastShutdownRecovery",
            WalModel { max_commits: 1, max_crashes: 0, rules: Rules::ALL },
            "FastShutdownRecovery",
            |_, s| s.reaches_fast_shutdown_recovery(),
        ),
        (
            "ReachesForceDrop",
            WalModel { max_commits: 1, max_crashes: 1, rules: Rules::ALL },
            "ForceDrop",
            |_, s| s.reaches_force_drop(),
        ),
        (
            "ReachesMultiWalHost",
            WalModel { max_commits: 1, max_crashes: 1, rules: Rules::ALL },
            "MultiWalServed",
            |_, s| s.reaches_multi_wal_host(),
        ),
        (
            "ReachesOrderedDrain",
            WalModel { max_commits: 1, max_crashes: 0, rules: Rules::ALL },
            "OrderedDrain",
            |_, s| s.reaches_ordered_drain(),
        ),
        (
            "ReachesPunchAndCoalesce",
            WalModel { max_commits: 2, max_crashes: 0, rules: Rules::ALL },
            "PunchAndCoalesce",
            |_, s| s.reaches_punch_and_coalesce(),
        ),
        (
            "ReachesReattachDrain",
            WalModel { max_commits: 1, max_crashes: 1, rules: Rules::ALL },
            "ReattachDrain",
            |_, s| s.reaches_reattach_drain(),
        ),
    ];

    for &(label, model, witness_name, witness) in reaches {
        crate::check::check_reaches(label, model, witness_name, witness, threads);
    }
}
