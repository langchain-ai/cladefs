// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Stateright translation of `specs/bucket/Bucket.tla`.
//!
//! Covers all 31 intact `specs/bucket/Bucket*.cfg` models (including
//! `HandoffSpec`'s `BucketHandoff`), all 44 `specs/bucket/mutations/No*.cfg`
//! rule-removal mutations, and all 27 `specs/bucket/mutations/Reaches*.cfg`
//! reachability witnesses.
//!
//! `SYMMETRY HostPerms` is implemented via [`stateright::Representative`] on
//! [`State`]. The action property `NamedEpochsStay` is checked on every
//! transition in [`Model::next_state`] and exposed via
//! `Property::always("NamedEpochsStay", ...)`.

use smallvec::SmallVec;
use stateright::{Model, Property, Representative};

use crate::check::{check_intact, check_intact_sym, check_mutation, check_reaches};

pub const MAX_HOSTS: usize = 3;
pub const MAX_CELLS: usize = 3;
pub const MAX_SEGS: usize = 6;
pub const MAX_EPOCHS: usize = 3;
pub const MAX_COMMITS: usize = 3;
pub const MAX_EXTS: usize = 3;
pub const MAX_PASSES: usize = 3;

// Error flags (`errors` variable in `Bucket.tla`).
pub const ERR_LOG_ENDS_IN_COMMIT: u8 = 1 << 0;
pub const ERR_WAL_DIVERGED: u8 = 1 << 1;
pub const ERR_PASS_LOST_LIVE: u8 = 1 << 2;

// Reachability flags (`seen` variable in `Bucket.tla`).
pub const SEEN_ACK_REFUSED: u32 = 1 << 0;
pub const SEEN_MAKING_RESUMED: u32 = 1 << 1;
pub const SEEN_LANDED_AFTER_GET: u32 = 1 << 2;
pub const SEEN_OPEN_REFUSED: u32 = 1 << 3;
pub const SEEN_LATE_STATE: u32 = 1 << 4;
pub const SEEN_MID_TAKE_SKIPPED: u32 = 1 << 5;
pub const SEEN_REREAD_CHANGED: u32 = 1 << 6;
pub const SEEN_TAKEN_AFTER_LISTING: u32 = 1 << 7;
pub const SEEN_UPLOAD_BEFORE_STATE: u32 = 1 << 8;
pub const SEEN_ACK_OPENED: u32 = 1 << 9;
pub const SEEN_LAZY_LATE_STATE: u32 = 1 << 10;
pub const SEEN_EAGER_RETURN: u32 = 1 << 11;
pub const SEEN_ACK_UNRECORDED: u32 = 1 << 12;
pub const SEEN_PAST_END_WALKED: u32 = 1 << 13;
pub const SEEN_DROPPED_PAST_END: u32 = 1 << 14;
pub const SEEN_PAST_STATE_END: u32 = 1 << 15;
pub const SEEN_LOCAL_MADE: u32 = 1 << 16;
pub const SEEN_LOCAL_FORK: u32 = 1 << 17;
pub const SEEN_LOCAL_FORK_FAILED: u32 = 1 << 18;
pub const SEEN_PASS_OVER_UNMADE: u32 = 1 << 19;
pub const SEEN_WRITER_COUNT_REFUSED: u32 = 1 << 20;
pub const SEEN_RESTORE_REFUSED: u32 = 1 << 21;
pub const SEEN_WRITER_LATE_DELETE: u32 = 1 << 22;
pub const SEEN_WRITER_OVERLAP_DELETE: u32 = 1 << 23;
pub const SEEN_WRITER_FORK_WIN: u32 = 1 << 24;
pub const SEEN_WRITER_DROP_WIN: u32 = 1 << 25;
pub const SEEN_WRITER_KEPT_RECOVERY: u32 = 1 << 26;

#[inline]
const fn bit(idx: u8) -> u8 {
    1u8 << idx
}

#[inline]
const fn commit_bit(t: u8) -> u8 {
    1u8 << (t - 1)
}

#[inline]
const fn cell_bit(b: u8) -> u8 {
    1u8 << (b - 1)
}

/// The 40 protocol rules in `AllRules` of `Bucket.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rules {
    pub writer_counts: bool,
    pub writer_lists_after: bool,
    pub writer_keeps_recovery: bool,
    pub writer_prefixes: bool,
    pub pass_prefixes: bool,
    pub head_swap: bool,
    pub swaps_in_place: bool,
    pub epoch_keys: bool,
    pub collector_epochs: bool,
    pub epoch_sequences: bool,
    pub candidates_first: bool,
    pub tokens: bool,
    pub delete_tokens: bool,
    pub forks_check: bool,
    pub forks_pending: bool,
    pub collector_abandons: bool,
    pub wal_follows: bool,
    pub acks_between_commits: bool,
    pub whole_commits_kept: bool,
    pub references: bool,
    pub forks_refer_first: bool,
    pub references_held: bool,
    pub references_relisted: bool,
    pub origins_kept: bool,
    pub forks_record_first: bool,
    pub retirements_marked: bool,
    pub versions_kept: bool,
    pub versions_carried: bool,
    pub versions_acked: bool,
    pub prefix_before_get: bool,
    pub states_trusted: bool,
    pub collector_reread: bool,
    pub contiguous_prefix: bool,
    pub dropped_named: bool,
    pub collector_to_state_end: bool,
    pub record_before_upload: bool,
    pub state_before_ack: bool,
    pub wal_acks_after_state: bool,
    pub reread_after_listing: bool,
    pub makings_kept: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        writer_counts: true,
        writer_lists_after: true,
        writer_keeps_recovery: true,
        writer_prefixes: true,
        pass_prefixes: true,
        head_swap: true,
        swaps_in_place: true,
        epoch_keys: true,
        collector_epochs: true,
        epoch_sequences: true,
        candidates_first: true,
        tokens: true,
        delete_tokens: true,
        forks_check: true,
        forks_pending: true,
        collector_abandons: true,
        wal_follows: true,
        acks_between_commits: true,
        whole_commits_kept: true,
        references: true,
        forks_refer_first: true,
        references_held: true,
        references_relisted: true,
        origins_kept: true,
        forks_record_first: true,
        retirements_marked: true,
        versions_kept: true,
        versions_carried: true,
        versions_acked: true,
        prefix_before_get: true,
        states_trusted: true,
        collector_reread: true,
        contiguous_prefix: true,
        dropped_named: true,
        collector_to_state_end: true,
        record_before_upload: true,
        state_before_ack: true,
        wal_acks_after_state: true,
        reread_after_listing: true,
        makings_kept: true,
    };
}

/// The 32 step capability flags in `AllCan` of `Bucket.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CanFlags {
    pub transfer: bool,
    pub writer_clean: bool,
    pub writer_seen: bool,
    pub commit: bool,
    pub mint: bool,
    pub seg: bool,
    pub own: bool,
    pub free: bool,
    pub relocate: bool,
    pub restore: bool,
    pub delete: bool,
    pub place: bool,
    pub checkpoint: bool,
    pub collect: bool,
    pub crash: bool,
    pub disk: bool,
    pub overlap: bool,
    pub span: bool,
    pub span_on: bool,
    pub cut: bool,
    pub delete_root: bool,
    pub version: bool,
    pub drop_version: bool,
    pub state: bool,
    pub ack_split: bool,
    pub late_states: bool,
    pub slow_claim: bool,
    pub make_local: bool,
    pub local_fork: bool,
    pub open_lazy: bool,
    pub list_split: bool,
    pub unrecorded: bool,
}

impl CanFlags {
    pub const NONE: Self = Self {
        transfer: false,
        writer_clean: false,
        writer_seen: false,
        commit: false,
        mint: false,
        seg: false,
        own: false,
        free: false,
        relocate: false,
        restore: false,
        delete: false,
        place: false,
        checkpoint: false,
        collect: false,
        crash: false,
        disk: false,
        overlap: false,
        span: false,
        span_on: false,
        cut: false,
        delete_root: false,
        version: false,
        drop_version: false,
        state: false,
        ack_split: false,
        late_states: false,
        slow_claim: false,
        make_local: false,
        local_fork: false,
        open_lazy: false,
        list_split: false,
        unrecorded: false,
    };
}

/// Configuration parameters of `Bucket.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct BucketModel {
    pub num_hosts: u8,
    pub num_cells: u8,
    pub root: u8,
    pub segs: u8,
    pub max_takes: u8,
    pub max_commits: u8,
    pub max_mints: u8,
    pub max_passes: u8,
    pub max_places: u8,
    pub max_crashes: u8,
    pub can: CanFlags,
    pub rules: Rules,
}

impl BucketModel {
    /// Matches `specs/bucket/Bucket.cfg`.
    pub const BUCKET: Self = Self {
        num_hosts: 2,
        num_cells: 2,
        root: 1,
        segs: 4,
        max_takes: 2,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags {
            commit: true,
            crash: true,
            disk: true,
            checkpoint: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCells.cfg`.
    pub const BUCKET_CELLS: Self = Self {
        num_hosts: 1,
        num_cells: 3,
        root: 1,
        segs: 1,
        max_takes: 2,
        max_commits: 2,
        max_mints: 0,
        max_passes: 3,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            version: true,
            restore: true,
            delete: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCellsVersions.cfg`.
    pub const BUCKET_CELLS_VERSIONS: Self = Self {
        num_hosts: 1,
        num_cells: 3,
        root: 1,
        segs: 2,
        max_takes: 1,
        max_commits: 1,
        max_mints: 0,
        max_passes: 2,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            version: true,
            drop_version: true,
            restore: true,
            delete_root: true,
            collect: true,
            overlap: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCleanup.cfg`.
    pub const BUCKET_CLEANUP: Self = Self {
        num_hosts: 1,
        num_cells: 2,
        root: 1,
        segs: 2,
        max_takes: 1,
        max_commits: 2,
        max_mints: 0,
        max_passes: 0,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            version: true,
            drop_version: true,
            restore: true,
            checkpoint: true,
            writer_clean: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCleanupPass.cfg`.
    pub const BUCKET_CLEANUP_PASS: Self = Self {
        num_hosts: 1,
        num_cells: 1,
        root: 1,
        segs: 2,
        max_takes: 1,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            version: true,
            drop_version: true,
            checkpoint: true,
            collect: true,
            writer_clean: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCleanupRelocate.cfg`.
    pub const BUCKET_CLEANUP_RELOCATE: Self = Self {
        num_hosts: 1,
        num_cells: 1,
        root: 1,
        segs: 2,
        max_takes: 1,
        max_commits: 2,
        max_mints: 1,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            mint: true,
            seg: true,
            own: true,
            free: true,
            relocate: true,
            checkpoint: true,
            collect: true,
            writer_clean: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCleanupTakeover.cfg`.
    pub const BUCKET_CLEANUP_TAKEOVER: Self = Self {
        num_hosts: 2,
        num_cells: 1,
        root: 1,
        segs: 2,
        max_takes: 2,
        max_commits: 2,
        max_mints: 0,
        max_passes: 0,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            checkpoint: true,
            late_states: true,
            writer_clean: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCleanupTakeoverVer.cfg`.
    pub const BUCKET_CLEANUP_TAKEOVER_VER: Self = Self {
        num_hosts: 2,
        num_cells: 1,
        root: 1,
        segs: 2,
        max_takes: 2,
        max_commits: 1,
        max_mints: 0,
        max_passes: 0,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            version: true,
            drop_version: true,
            checkpoint: true,
            late_states: true,
            writer_clean: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketCompaction.cfg` (13M states in tlx).
    pub const BUCKET_COMPACTION: Self = Self {
        num_hosts: 2,
        num_cells: 1,
        root: 1,
        segs: 3,
        max_takes: 2,
        max_commits: 2,
        max_mints: 2,
        max_passes: 2,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            mint: true,
            seg: true,
            free: true,
            checkpoint: true,
            collect: true,
            relocate: true,
            ack_split: true,
            late_states: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketInherit.cfg`.
    pub const BUCKET_INHERIT: Self = Self {
        num_hosts: 1,
        num_cells: 2,
        root: 1,
        segs: 4,
        max_takes: 1,
        max_commits: 3,
        max_mints: 1,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            mint: true,
            own: true,
            free: true,
            version: true,
            restore: true,
            delete: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketLateStates.cfg`.
    pub const BUCKET_LATE_STATES: Self = Self {
        num_hosts: 2,
        num_cells: 1,
        root: 1,
        segs: 3,
        max_takes: 2,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            version: true,
            drop_version: true,
            collect: true,
            ack_split: true,
            late_states: true,
            list_split: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketLazyOpen.cfg` (9.7M states in tlx).
    pub const BUCKET_LAZY_OPEN: Self = Self {
        num_hosts: 3,
        num_cells: 1,
        root: 1,
        segs: 4,
        max_takes: 3,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            checkpoint: true,
            collect: true,
            open_lazy: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketLazyOpenLate.cfg`.
    pub const BUCKET_LAZY_OPEN_LATE: Self = Self {
        num_hosts: 2,
        num_cells: 1,
        root: 1,
        segs: 3,
        max_takes: 2,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            version: true,
            drop_version: true,
            collect: true,
            ack_split: true,
            late_states: true,
            open_lazy: true,
            list_split: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketLazyOpenRace.cfg`.
    pub const BUCKET_LAZY_OPEN_RACE: Self = Self {
        num_hosts: 3,
        num_cells: 1,
        root: 1,
        segs: 3,
        max_takes: 3,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            collect: true,
            ack_split: true,
            late_states: true,
            open_lazy: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketLocalFork.cfg`.
    pub const BUCKET_LOCAL_FORK: Self = Self {
        num_hosts: 1,
        num_cells: 2,
        root: 1,
        segs: 2,
        max_takes: 2,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            version: true,
            drop_version: true,
            restore: true,
            local_fork: true,
            commit: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketLocalForkCrash.cfg`.
    pub const BUCKET_LOCAL_FORK_CRASH: Self = Self {
        num_hosts: 1,
        num_cells: 2,
        root: 1,
        segs: 2,
        max_takes: 2,
        max_commits: 1,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags {
            version: true,
            drop_version: true,
            restore: true,
            local_fork: true,
            commit: true,
            collect: true,
            crash: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketLocalMake.cfg`.
    pub const BUCKET_LOCAL_MAKE: Self = Self {
        num_hosts: 2,
        num_cells: 2,
        root: 1,
        segs: 2,
        max_takes: 3,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags {
            make_local: true,
            commit: true,
            collect: true,
            crash: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketOverlap.cfg`.
    pub const BUCKET_OVERLAP: Self = Self {
        num_hosts: 1,
        num_cells: 3,
        root: 1,
        segs: 3,
        max_takes: 1,
        max_commits: 1,
        max_mints: 0,
        max_passes: 2,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            version: true,
            drop_version: true,
            restore: true,
            delete: true,
            collect: true,
            overlap: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketOwn.cfg`.
    pub const BUCKET_OWN: Self = Self {
        num_hosts: 2,
        num_cells: 2,
        root: 1,
        segs: 4,
        max_takes: 2,
        max_commits: 2,
        max_mints: 2,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags { mint: true, own: true, free: true, collect: true, ..CanFlags::NONE },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketPlacements.cfg`.
    pub const BUCKET_PLACEMENTS: Self = Self {
        num_hosts: 2,
        num_cells: 2,
        root: 1,
        segs: 4,
        max_takes: 3,
        max_commits: 1,
        max_mints: 0,
        max_passes: 0,
        max_places: 2,
        max_crashes: 1,
        can: CanFlags {
            commit: true,
            place: true,
            delete: true,
            crash: true,
            disk: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketRefsForks.cfg`.
    pub const BUCKET_REFS_FORKS: Self = Self {
        num_hosts: 1,
        num_cells: 3,
        root: 1,
        segs: 2,
        max_takes: 1,
        max_commits: 1,
        max_mints: 0,
        max_passes: 2,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags {
            version: true,
            restore: true,
            crash: true,
            drop_version: true,
            delete_root: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketRelocationsForks.cfg` (8.3M states in tlx).
    pub const BUCKET_RELOCATIONS_FORKS: Self = Self {
        num_hosts: 1,
        num_cells: 2,
        root: 1,
        segs: 3,
        max_takes: 2,
        max_commits: 3,
        max_mints: 1,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            mint: true,
            seg: true,
            relocate: true,
            version: true,
            restore: true,
            checkpoint: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketRemovals.cfg`.
    pub const BUCKET_REMOVALS: Self = Self {
        num_hosts: 1,
        num_cells: 3,
        root: 1,
        segs: 1,
        max_takes: 2,
        max_commits: 1,
        max_mints: 0,
        max_passes: 3,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            version: true,
            drop_version: true,
            restore: true,
            delete: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketSpans.cfg`.
    pub const BUCKET_SPANS: Self = Self {
        num_hosts: 2,
        num_cells: 2,
        root: 1,
        segs: 6,
        max_takes: 3,
        max_commits: 2,
        max_mints: 2,
        max_passes: 0,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags {
            commit: true,
            mint: true,
            span: true,
            span_on: true,
            crash: true,
            disk: true,
            cut: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketSpansCollect.cfg`.
    pub const BUCKET_SPANS_COLLECT: Self = Self {
        num_hosts: 2,
        num_cells: 2,
        root: 1,
        segs: 4,
        max_takes: 2,
        max_commits: 2,
        max_mints: 2,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            mint: true,
            span: true,
            checkpoint: true,
            collect: true,
            relocate: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketTakeovers.cfg` (15M states in tlx).
    pub const BUCKET_TAKEOVERS: Self = Self {
        num_hosts: 3,
        num_cells: 1,
        root: 1,
        segs: 4,
        max_takes: 3,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            checkpoint: true,
            collect: true,
            ack_split: true,
            late_states: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketUnrecorded.cfg`.
    pub const BUCKET_UNRECORDED: Self = Self {
        num_hosts: 3,
        num_cells: 1,
        root: 1,
        segs: 4,
        max_takes: 3,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags {
            commit: true,
            checkpoint: true,
            collect: true,
            crash: true,
            open_lazy: true,
            unrecorded: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketVersions.cfg`.
    pub const BUCKET_VERSIONS: Self = Self {
        num_hosts: 1,
        num_cells: 2,
        root: 1,
        segs: 3,
        max_takes: 1,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 0,
        can: CanFlags {
            commit: true,
            version: true,
            drop_version: true,
            restore: true,
            checkpoint: true,
            delete_root: true,
            collect: true,
            list_split: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketVersionsTakeovers.cfg` (2.5M states in tlx).
    pub const BUCKET_VERSIONS_TAKEOVERS: Self = Self {
        num_hosts: 2,
        num_cells: 1,
        root: 1,
        segs: 2,
        max_takes: 2,
        max_commits: 2,
        max_mints: 0,
        max_passes: 1,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags {
            commit: true,
            version: true,
            drop_version: true,
            crash: true,
            cut: true,
            disk: true,
            collect: true,
            ..CanFlags::NONE
        },
        rules: Rules::ALL,
    };

    /// Matches `specs/bucket/BucketWal.cfg`.
    pub const BUCKET_WAL: Self = Self {
        num_hosts: 2,
        num_cells: 2,
        root: 1,
        segs: 5,
        max_takes: 3,
        max_commits: 2,
        max_mints: 0,
        max_passes: 0,
        max_places: 0,
        max_crashes: 1,
        can: CanFlags { commit: true, crash: true, disk: true, checkpoint: true, ..CanFlags::NONE },
        rules: Rules::ALL,
    };
}

// -----------------------------------------------------------------------------
// Compact sorted set/map wrappers backed by exact-sized boxed slices.

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SortedSet<T>(Box<[T]>);

impl<T: Ord + Clone> SortedSet<T> {
    #[inline]
    pub fn new() -> Self {
        Self(Box::new([]))
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }

    #[inline]
    pub fn contains(&self, value: &T) -> bool {
        self.0.binary_search(value).is_ok()
    }

    pub fn from_vec(mut v: Vec<T>) -> Self {
        v.sort_unstable();
        v.dedup();
        Self(v.into_boxed_slice())
    }

    pub fn insert(&mut self, value: T) -> bool {
        match self.0.binary_search(&value) {
            Ok(_) => false,
            Err(pos) => {
                let mut v = Vec::with_capacity(self.0.len() + 1);
                v.extend_from_slice(&self.0[..pos]);
                v.push(value);
                v.extend_from_slice(&self.0[pos..]);
                self.0 = v.into_boxed_slice();
                true
            }
        }
    }

    pub fn remove(&mut self, value: &T) -> bool {
        match self.0.binary_search(value) {
            Ok(pos) => {
                let mut v = Vec::with_capacity(self.0.len() - 1);
                v.extend_from_slice(&self.0[..pos]);
                v.extend_from_slice(&self.0[pos + 1..]);
                self.0 = v.into_boxed_slice();
                true
            }
            // binary_search returns Err(insertion_idx) when absent, not an I/O error.
            Err(_) => false,
        }
    }

    pub fn retain<F: FnMut(&T) -> bool>(&mut self, mut keep: F) {
        if self.0.iter().all(&mut keep) {
            return;
        }
        let mut v = Vec::with_capacity(self.0.len());
        for item in self.0.iter() {
            if keep(item) {
                v.push(item.clone());
            }
        }
        self.0 = v.into_boxed_slice();
    }

    pub fn extend_from_slice(&mut self, other: &[T]) {
        if other.is_empty() {
            return;
        }
        let mut v = Vec::with_capacity(self.0.len() + other.len());
        v.extend_from_slice(&self.0);
        v.extend_from_slice(other);
        v.sort_unstable();
        v.dedup();
        self.0 = v.into_boxed_slice();
    }
}

impl<T: Ord + Clone> Default for SortedSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SortedMap<K, V>(Box<[(K, V)]>);

impl<K: Ord + Clone, V: Clone> SortedMap<K, V> {
    #[inline]
    pub fn new() -> Self {
        Self(Box::new([]))
    }

    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, (K, V)> {
        self.0.iter()
    }

    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self.0.binary_search_by(|(k, _)| k.cmp(key)) {
            Ok(idx) => Some(&self.0[idx].1),
            // binary_search returns Err(insertion_idx) when absent, not an error.
            Err(_) => None,
        }
    }

    #[inline]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self.0.binary_search_by(|(k, _)| k.cmp(key)) {
            Ok(idx) => Some(&mut self.0[idx].1),
            // binary_search returns Err(insertion_idx) when absent, not an error.
            Err(_) => None,
        }
    }

    pub fn insert(&mut self, key: K, val: V) {
        match self.0.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(pos) => {
                self.0[pos].1 = val;
            }
            Err(pos) => {
                let mut v = Vec::with_capacity(self.0.len() + 1);
                v.extend_from_slice(&self.0[..pos]);
                v.push((key, val));
                v.extend_from_slice(&self.0[pos..]);
                self.0 = v.into_boxed_slice();
            }
        }
    }

    pub fn remove(&mut self, key: &K) {
        if let Ok(pos) = self.0.binary_search_by(|(k, _)| k.cmp(key)) {
            let mut v = Vec::with_capacity(self.0.len() - 1);
            v.extend_from_slice(&self.0[..pos]);
            v.extend_from_slice(&self.0[pos + 1..]);
            self.0 = v.into_boxed_slice();
        }
    }

    pub fn retain<F: FnMut(&K, &V) -> bool>(&mut self, mut keep: F) {
        let mut all_kept = true;
        for (k, v) in self.0.iter() {
            if !keep(k, v) {
                all_kept = false;
                break;
            }
        }
        if all_kept {
            return;
        }
        let mut out = Vec::with_capacity(self.0.len());
        for (k, v) in self.0.iter() {
            if keep(k, v) {
                out.push((k.clone(), v.clone()));
            }
        }
        self.0 = out.into_boxed_slice();
    }

    pub fn from_entries(mut entries: Vec<(K, V)>) -> Self {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Self(entries.into_boxed_slice())
    }
}

impl<K: Ord + Clone, V: Clone> Default for SortedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

// -----------------------------------------------------------------------------
// Domain value types.

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ExtId {
    pub cell: u8,
    pub epoch: u8,
    pub seq: u8,
}

impl ExtId {
    const ZERO: Self = Self { cell: 0, epoch: 0, seq: 0 };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Loc {
    Seg { cell: u8, seg: u8, ke: u8 },
    Own { cell: u8, epoch: u8, seg: u8 },
}

impl Loc {
    const ZERO: Self = Self::Seg { cell: 0, seg: 0, ke: 0 };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ObjKey {
    Seg { cell: u8, seg: u8, ke: u8 },
    Ckpt { cell: u8, seg: u8, ke: u8 },
    State { cell: u8, epoch: u8, n: u8 },
    Own { cell: u8, epoch: u8, seg: u8, ext: ExtId },
    Head { cell: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WrittenKey {
    Seg { cell: u8, seg: u8, ke: u8 },
    Ckpt { cell: u8, seg: u8, ke: u8 },
    State { cell: u8, epoch: u8, n: u8 },
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WrittenObj {
    Seg(SegObj),
    Ckpt(CellState),
    State(StateObj),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Maker {
    None,
    Root(u8),
    Made { cell: u8, host: u8 },
    Restore { cell: u8, host: u8 },
    Deletion { host: u8 },
}

impl Maker {
    #[inline]
    fn permute(self, perm: [u8; MAX_HOSTS]) -> Self {
        match self {
            Self::None => Self::None,
            Self::Root(c) => Self::Root(c),
            Self::Made { cell, host } => Self::Made { cell, host: perm[host as usize] },
            Self::Restore { cell, host } => Self::Restore { cell, host: perm[host as usize] },
            Self::Deletion { host } => Self::Deletion { host: perm[host as usize] },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RecordKind {
    Root,
    Forking,
    Fork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Runs {
    pub len: u8,
    pub epochs: [u8; MAX_SEGS],
}

impl Runs {
    pub const EMPTY: Self = Self { len: 0, epochs: [0; MAX_SEGS] };

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.epochs[..self.len as usize]
    }

    #[inline]
    pub fn push(&mut self, epoch: u8) {
        self.epochs[self.len as usize] = epoch;
        self.len += 1;
    }

    #[inline]
    pub fn truncate(&mut self, new_len: u8) {
        for slot in &mut self.epochs[new_len as usize..self.len as usize] {
            *slot = 0;
        }
        self.len = new_len;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Record {
    pub kind: RecordKind,
    pub origin: Option<(u8, u8)>,
    pub ver: Option<(u8, u8)>,
    pub base: u8,
    pub maker: Maker,
    pub epoch: u8,
    pub token: u8,
    pub holder: u8,
    pub opened: u8,
    pub runs: Runs,
}

impl Record {
    #[inline]
    pub const fn new(kind: RecordKind, origin: Option<(u8, u8)>, maker: Maker, base: u8) -> Self {
        Self {
            kind,
            origin,
            ver: None,
            base,
            maker,
            epoch: 0,
            token: 0,
            holder: 0,
            opened: 0,
            runs: Runs::EMPTY,
        }
    }

    #[inline]
    fn permute(mut self, perm: [u8; MAX_HOSTS]) -> Self {
        self.maker = self.maker.permute(perm);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Cont {
    pub commit: u8,
    pub ext: ExtId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SegObj {
    pub epoch: u8,
    pub commit: u8,
    pub ext: Option<ExtId>,
    pub own: Option<ExtId>,
    pub free: Option<ExtId>,
    pub next: (u8, u8),
    pub ver: Option<u8>,
    pub cont: Option<Cont>,
}

/// Fixed-capacity sorted map from `ExtId` to `Loc` (`MaxMints <= 3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ExtMap {
    pub len: u8,
    pub entries: [(ExtId, Loc); MAX_EXTS],
}

impl ExtMap {
    pub const EMPTY: Self = Self { len: 0, entries: [(ExtId::ZERO, Loc::ZERO); MAX_EXTS] };

    #[inline]
    pub fn as_slice(&self) -> &[(ExtId, Loc)] {
        &self.entries[..self.len as usize]
    }

    #[inline]
    pub fn get(&self, x: ExtId) -> Option<Loc> {
        match self.as_slice().binary_search_by(|(k, _)| k.cmp(&x)) {
            Ok(i) => Some(self.entries[i].1),
            // binary_search returns Err(insertion_idx) when absent, not an error.
            Err(_) => None,
        }
    }

    #[inline]
    pub fn contains_key(&self, x: ExtId) -> bool {
        self.as_slice().binary_search_by(|(k, _)| k.cmp(&x)).is_ok()
    }

    pub fn put(&mut self, x: ExtId, loc: Loc) {
        match self.as_slice().binary_search_by(|(k, _)| k.cmp(&x)) {
            Ok(pos) => {
                self.entries[pos].1 = loc;
            }
            Err(pos) => {
                let n = self.len as usize;
                assert!(n < MAX_EXTS, "ExtMap capacity exceeded");
                for i in (pos..n).rev() {
                    self.entries[i + 1] = self.entries[i];
                }
                self.entries[pos] = (x, loc);
                self.len += 1;
            }
        }
    }

    pub fn drop_key(&mut self, x: ExtId) {
        if let Ok(pos) = self.as_slice().binary_search_by(|(k, _)| k.cmp(&x)) {
            let n = self.len as usize;
            for i in pos..(n - 1) {
                self.entries[i] = self.entries[i + 1];
            }
            self.entries[n - 1] = (ExtId::ZERO, Loc::ZERO);
            self.len -= 1;
        }
    }

    pub fn over(mut self, other: &Self) -> Self {
        for &(x, loc) in other.as_slice() {
            self.put(x, loc);
        }
        self
    }

    pub fn keys_equal(&self, keys: &[ExtId]) -> bool {
        if self.len as usize != keys.len() {
            return false;
        }
        self.as_slice().iter().zip(keys.iter()).all(|((k, _), rhs)| k == rhs)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Begun {
    pub commit: u8,
    pub runs: ExtMap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CellState {
    pub ext: ExtMap,
    pub tip: u8,
    pub next: (u8, u8),
    pub through: i8,
    pub begun: Option<Begun>,
    pub hist: u8,
    pub dup: bool,
}

impl CellState {
    pub const FRESH: Self = Self {
        ext: ExtMap::EMPTY,
        tip: 0,
        next: (0, 0),
        through: -1,
        begun: None,
        hist: 0,
        dup: false,
    };

    #[inline]
    pub const fn inherit(st: &Self) -> Self {
        Self {
            ext: st.ext,
            tip: st.tip,
            next: (0, 0),
            through: -1,
            begun: None,
            hist: st.hist,
            dup: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VerEntry {
    pub id: u8,
    pub at: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StateObj {
    pub e: u8,
    pub n: u8,
    pub end: u8,
    pub runs: Runs,
    pub ckpt: Option<(u8, u8)>,
    pub vers: SmallVec<[VerEntry; 4]>,
    pub dropped: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Ref {
    pub p: u8,
    pub at: u8,
    pub c: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OwnExt {
    pub b: u8,
    pub e: u8,
    pub s: u8,
    pub x: ExtId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct InflightSeg {
    pub h: u8,
    pub b: u8,
    pub g: u8,
    pub s: u8,
    pub o: SegObj,
}

impl InflightSeg {
    #[inline]
    fn permute(mut self, perm: [u8; MAX_HOSTS]) -> Self {
        self.h = perm[self.h as usize];
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct InflightState {
    pub h: u8,
    pub b: u8,
    pub g: u8,
    pub o: StateObj,
}

impl InflightState {
    #[inline]
    fn permute(&self, perm: [u8; MAX_HOSTS]) -> Self {
        Self { h: perm[self.h as usize], b: self.b, g: self.g, o: self.o.clone() }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct WalEntry {
    pub s: u8,
    pub o: SegObj,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CkptPut {
    pub q: u8,
    pub st: CellState,
    pub landed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AckGetState {
    pub n: u8,
    pub ok: bool,
    pub first: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StatePut {
    pub n: u8,
    pub landed: bool,
    pub drops: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SessionPc {
    Claiming,
    Walk,
    Read,
    State,
    Opening,
    Ready,
    Stopped,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Session {
    pub gen_id: u8,
    pub pc: SessionPc,
    pub epoch: u8,
    pub token: u8,
    pub origin: Option<(u8, u8)>,
    pub from: u8,
    pub st: CellState,
    pub at: u8,
    pub end: u8,
    pub runs: Runs,
    pub chain: Runs,
    pub hckpt: Option<(u8, u8)>,
    pub seq: u8,
    pub next: (u8, u8),
    pub up: u8,
    pub done: u8,
    pub open: SmallVec<[ExtId; 2]>,
    pub ckpt_through: i8,
    pub ckpt_put: Option<CkptPut>,
    pub durable: Option<u8>,
    pub vers: SmallVec<[VerEntry; 4]>,
    pub dropped: u8,
    pub pdrops: u8,
    pub get: Option<AckGetState>,
    pub sn: u8,
    pub sput: Option<StatePut>,
    pub dirty: bool,
    pub rec: Record,
    pub unmade: bool,
    pub lazy: bool,
}

impl Session {
    fn claiming(rec: Record) -> Self {
        Self {
            gen_id: 0,
            pc: SessionPc::Claiming,
            epoch: 0,
            token: 0,
            origin: None,
            from: 0,
            st: CellState::FRESH,
            at: 0,
            end: 0,
            runs: Runs::EMPTY,
            chain: Runs::EMPTY,
            hckpt: None,
            seq: 0,
            next: (0, 0),
            up: 0,
            done: 0,
            open: SmallVec::new(),
            ckpt_through: -1,
            ckpt_put: None,
            durable: None,
            vers: SmallVec::new(),
            dropped: 0,
            pdrops: 0,
            get: None,
            sn: 0,
            sput: None,
            dirty: false,
            rec,
            unmade: false,
            lazy: false,
        }
    }

    fn permute(&self, perm: [u8; MAX_HOSTS]) -> Self {
        let mut out = self.clone();
        out.rec = out.rec.permute(perm);
        out
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ProcOp {
    Delete,
    Restore,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ProcPc {
    End,
    Record,
    Refer,
    Fork,
    Check,
    Make,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Proc {
    pub op: ProcOp,
    pub b: u8,
    pub pc: ProcPc,
    pub o: Maker,
    pub tk: u8,
    pub og: Option<(u8, u8)>,
    pub bs: u8,
    pub v: Option<(u8, u8)>,
    pub lg: u8,
}

impl Proc {
    #[inline]
    fn permute(mut self, perm: [u8; MAX_HOSTS]) -> Self {
        self.o = self.o.permute(perm);
        self
    }

    #[inline]
    const fn is_local_making(&self) -> bool {
        self.lg > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Making {
    pub b: u8,
    pub rec: Record,
}

impl Making {
    #[inline]
    fn permute(mut self, perm: [u8; MAX_HOSTS]) -> Self {
        self.rec = self.rec.permute(perm);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GcPc {
    Idle,
    List,
    Recover,
    Relist,
    Finish,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GcLive {
    pub ext: ExtMap,
    pub end: u8,
    pub epoch: u8,
    pub ckpt: Option<(u8, u8)>,
    pub sn: u8,
    pub touched: SortedSet<ObjKey>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct KeptState {
    pub ext: ExtMap,
    pub touched: SortedSet<ObjKey>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GcPass {
    pub pc: GcPc,
    pub cell: u8,
    pub objs: SortedSet<ObjKey>,
    pub rec: Option<Record>,
    pub rec0: Option<Record>,
    pub live: Option<GcLive>,
    pub refs: SortedSet<Ref>,
    pub pts: SortedSet<KeptState>,
    pub stale: SortedSet<Ref>,
    pub sts: SortedSet<StateObj>,
    pub fresh: bool,
}

impl GcPass {
    fn idle_for(cell: u8) -> Self {
        Self {
            pc: GcPc::Idle,
            cell,
            objs: SortedSet::new(),
            rec: None,
            rec0: None,
            live: None,
            refs: SortedSet::new(),
            pts: SortedSet::new(),
            stale: SortedSet::new(),
            sts: SortedSet::new(),
            fresh: false,
        }
    }

    fn permute(&self, perm: [u8; MAX_HOSTS]) -> Self {
        let mut out = self.clone();
        out.rec = out.rec.map(|r| r.permute(perm));
        out.rec0 = out.rec0.map(|r| r.permute(perm));
        out
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CommitInfo {
    pub cell: u8,
    pub parent: u8,
    pub seals: SmallVec<[ExtId; 2]>,
    pub free: Option<ExtId>,
    pub ver: bool,
    pub asked: bool,
    pub dropped: bool,
}

/// Pending writer inline cleanup (`clean.pend` in `Bucket.tla`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CleanPend {
    pub b: u8,
    pub e: u8,
    pub sn: u8,
    pub d: SortedSet<ObjKey>,
    pub kept: bool,
}

/// Host-dependent portion of [`State`], canonicalized over `SYMMETRY HostPerms`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HostPart {
    pub ses: SortedMap<(u8, u8), Session>,
    pub wal: SortedMap<(u8, u8), Box<[WalEntry]>>,
    pub proc: SortedMap<u8, Proc>,
    pub makings: SortedSet<(u8, Making)>,
    pub tok: [[u8; MAX_CELLS]; MAX_HOSTS],
    pub head: [Option<Record>; MAX_CELLS],
    pub sinflight: SortedSet<InflightState>,
    pub inflight: SortedSet<InflightSeg>,
    pub makers: SortedSet<(u8, Maker)>,
    pub doomed: SortedSet<Maker>,
    pub gc: Box<[GcPass]>,
    pub clean_pre: SortedMap<(u8, u8), SortedSet<Ref>>,
}

impl HostPart {
    fn permute(&self, perm: [u8; MAX_HOSTS]) -> Self {
        let ses = SortedMap::from_entries(
            self.ses.iter().map(|((h, b), s)| ((perm[*h as usize], *b), s.permute(perm))).collect(),
        );
        let wal = SortedMap::from_entries(
            self.wal.iter().map(|((h, b), w)| ((perm[*h as usize], *b), w.clone())).collect(),
        );
        let proc = SortedMap::from_entries(
            self.proc.iter().map(|(h, p)| (perm[*h as usize], p.permute(perm))).collect(),
        );
        let makings = SortedSet::from_vec(
            self.makings.iter().map(|&(h, m)| (perm[h as usize], m.permute(perm))).collect(),
        );
        let mut tok = [[0u8; MAX_CELLS]; MAX_HOSTS];
        for (h, &row) in self.tok.iter().enumerate() {
            tok[perm[h] as usize] = row;
        }
        let mut head = [None; MAX_CELLS];
        for (i, slot) in self.head.iter().enumerate() {
            head[i] = slot.map(|r| r.permute(perm));
        }
        let sinflight =
            SortedSet::from_vec(self.sinflight.iter().map(|m| m.permute(perm)).collect());
        let inflight =
            SortedSet::from_vec(self.inflight.iter().map(|&m| m.permute(perm)).collect());
        let makers =
            SortedSet::from_vec(self.makers.iter().map(|&(b, m)| (b, m.permute(perm))).collect());
        let doomed = SortedSet::from_vec(self.doomed.iter().map(|&m| m.permute(perm)).collect());
        let gc: Vec<GcPass> = self.gc.iter().map(|g| g.permute(perm)).collect();
        let clean_pre = SortedMap::from_entries(
            self.clean_pre
                .iter()
                .map(|((h, b), rs)| ((perm[*h as usize], *b), rs.clone()))
                .collect(),
        );
        Self {
            ses,
            wal,
            proc,
            makings,
            tok,
            head,
            sinflight,
            inflight,
            makers,
            doomed,
            gc: gc.into_boxed_slice(),
            clean_pre,
        }
    }
}

/// Complete state of `specs/bucket/Bucket.tla`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct State {
    pub host: HostPart,
    pub clean_pend: Option<Box<CleanPend>>,
    pub seg: SortedMap<(u8, u8, u8), SegObj>,
    pub own: SortedSet<OwnExt>,
    pub ckpt: SortedMap<(u8, u8, u8), CellState>,
    pub states: SortedSet<(u8, StateObj)>,
    pub refs: SortedSet<Ref>,
    pub marked: SortedSet<Ref>,
    pub retired: SortedSet<Ref>,
    pub written: SortedMap<WrittenKey, WrittenObj>,
    pub commits: Box<[CommitInfo]>,
    pub relocated: SortedSet<ObjKey>,
    pub minted: SortedSet<ExtId>,
    pub acked: [u8; MAX_CELLS],
    pub taken: [i8; MAX_CELLS],
    pub placed: [u8; MAX_CELLS],
    pub gone: u8,
    pub next_tag: u8,
    pub twice: bool,
    pub keys_written_twice: bool,
    pub errors: u8,
    pub seen: u32,
    pub gen_id: u8,
    pub takes: u8,
    pub passes: u8,
    pub places: u8,
    pub crashes: u8,
    pub mints: u8,
    pub named_epochs_stay_violated: bool,
    pub num_hosts: u8,
}

impl Representative for State {
    fn representative(&self) -> Self {
        match self.num_hosts {
            2 => {
                let cand = self.host.permute([1, 0, 2]);
                if cand < self.host {
                    let mut out = self.clone();
                    out.host = cand;
                    out
                } else {
                    self.clone()
                }
            }
            3 => {
                const PERMS: [[u8; MAX_HOSTS]; 5] =
                    [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
                let mut best: Option<HostPart> = None;
                for perm in PERMS {
                    let cand = self.host.permute(perm);
                    let better = match &best {
                        Some(b) => cand < *b,
                        None => cand < self.host,
                    };
                    if better {
                        best = Some(cand);
                    }
                }
                let mut out = self.clone();
                if let Some(b) = best {
                    out.host = b;
                }
                out
            }
            _ => self.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CommitOp {
    Plain,
    Version,
    Seg(ExtId),
    Relocate(ExtId),
    Own(ExtId),
    Free(ExtId),
    Span1 { x: ExtId, on: bool },
    Span2 { x: ExtId, y: ExtId, on: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Action {
    Claim { h: u8, b: u8 },
    ClaimRead { h: u8, b: u8 },
    ClaimWrite { h: u8, b: u8 },
    Freeze { h: u8, b: u8 },
    MakeLocal { h: u8, b: u8 },
    CreateRecord { h: u8, b: u8 },
    ResumeMaking { h: u8, b: u8 },
    RecoverRead { h: u8, b: u8 },
    OpenState { h: u8, b: u8 },
    OpenGet { h: u8, b: u8 },
    LazyState { h: u8, b: u8 },
    Mint { h: u8, b: u8 },
    Commit { h: u8, b: u8, op: CommitOp },
    Upload { h: u8, b: u8 },
    AckGet { h: u8, b: u8 },
    AckApply { h: u8, b: u8, recorded: bool },
    AckNow { h: u8, b: u8, recorded: bool },
    Checkpoint { h: u8, b: u8 },
    CheckpointLand { h: u8, b: u8 },
    WriteState { h: u8, b: u8 },
    StateCount { h: u8, b: u8 },
    DropVersion { h: u8, b: u8, v: VerEntry },
    StateLand(u16),
    Crash { h: u8, lose: bool, cuts: [u8; MAX_CELLS] },
    ProcStep(u8),
    Place { h: u8, b: u8 },
    StartDelete { h: u8, b: u8 },
    StartRestore { h: u8, c: u8, p: u8, v: VerEntry },
    Land(u16),
    GcStart(u8),
    GcList(u8),
    GcRecover(u8),
    GcRelist(u8),
    GcFinish(u8),
    WriterPreList { h: u8, b: u8 },
    WriterCleanPlan { h: u8, b: u8 },
    WriterCleanApply,
}

// -----------------------------------------------------------------------------
// State accessors & mutation helpers.

fn insert_ver(vers: &mut SmallVec<[VerEntry; 4]>, entry: VerEntry) {
    if let Err(pos) = vers.binary_search(&entry) {
        vers.insert(pos, entry);
    }
}

fn remove_ver(vers: &mut SmallVec<[VerEntry; 4]>, entry: &VerEntry) {
    if let Ok(pos) = vers.binary_search(entry) {
        vers.remove(pos);
    }
}

fn insert_ext(exts: &mut SmallVec<[ExtId; 2]>, x: ExtId) {
    if let Err(pos) = exts.binary_search(&x) {
        exts.insert(pos, x);
    }
}

fn remove_ext(exts: &mut SmallVec<[ExtId; 2]>, x: &ExtId) {
    if let Ok(pos) = exts.binary_search(x) {
        exts.remove(pos);
    }
}

#[inline]
fn runs_ext(o: &SegObj, x: ExtId) -> bool {
    o.ext == Some(x) || o.cont.is_some_and(|c| c.ext == x)
}

#[inline]
fn seg_commit(o: &SegObj) -> u8 {
    if o.commit != 0 {
        o.commit
    } else {
        o.cont.expect("continuation segment must carry cont").commit
    }
}

fn commits_of(ws: &[WalEntry]) -> u8 {
    let mut mask = 0u8;
    for w in ws {
        if w.o.commit != 0 {
            mask |= commit_bit(w.o.commit);
        }
    }
    mask
}

impl State {
    #[inline]
    fn ses(&self, h: u8, b: u8) -> Option<&Session> {
        self.host.ses.get(&(h, b))
    }

    #[inline]
    fn set_ses(&mut self, h: u8, b: u8, s: Session) {
        self.host.ses.insert((h, b), s);
    }

    #[inline]
    fn stop_ses(&mut self, h: u8, b: u8) {
        if let Some(s) = self.host.ses.get_mut(&(h, b)) {
            s.pc = SessionPc::Stopped;
        }
    }

    #[inline]
    fn wal_of(&self, h: u8, b: u8) -> &[WalEntry] {
        match self.host.wal.get(&(h, b)) {
            Some(w) => w,
            None => &[],
        }
    }

    #[inline]
    fn set_wal(&mut self, h: u8, b: u8, entries: Vec<WalEntry>) {
        if entries.is_empty() {
            self.host.wal.remove(&(h, b));
        } else {
            self.host.wal.insert((h, b), entries.into_boxed_slice());
        }
    }

    #[inline]
    fn head(&self, b: u8) -> Option<&Record> {
        self.host.head[(b - 1) as usize].as_ref()
    }

    #[inline]
    fn head_copy(&self, b: u8) -> Option<Record> {
        self.host.head[(b - 1) as usize]
    }

    #[inline]
    fn set_head(&mut self, b: u8, rec: Option<Record>) {
        self.host.head[(b - 1) as usize] = rec;
    }

    #[inline]
    fn is_gone(&self, b: u8) -> bool {
        (self.gone & cell_bit(b)) != 0
    }

    #[inline]
    fn ready(&self, h: u8, b: u8) -> bool {
        self.ses(h, b).is_some_and(|s| s.pc == SessionPc::Ready)
    }

    #[inline]
    fn taking(&self, s: &Session, b: u8) -> bool {
        self.head(b).is_some_and(|r| r.epoch == s.epoch && r.holder == s.gen_id)
    }

    fn record_write(&mut self, key: WrittenKey, obj: WrittenObj) {
        if let Some(prev) = self.written.get(&key) {
            if *prev != obj {
                self.keys_written_twice = true;
            }
        } else {
            self.written.insert(key, obj);
        }
    }

    fn states_for_cell(&self, b: u8) -> Vec<StateObj> {
        self.states
            .iter()
            .filter_map(|(cell, st)| if *cell == b { Some(st.clone()) } else { None })
            .collect()
    }

    fn push_commit(&mut self, info: CommitInfo) {
        let mut v = Vec::with_capacity(self.commits.len() + 1);
        v.extend_from_slice(&self.commits);
        v.push(info);
        self.commits = v.into_boxed_slice();
    }

    fn push_gc(&mut self, pass: GcPass) {
        let mut v = Vec::with_capacity(self.host.gc.len() + 1);
        v.extend_from_slice(&self.host.gc);
        v.push(pass);
        self.host.gc = v.into_boxed_slice();
    }
}

// -----------------------------------------------------------------------------
// Recovery, views, truth, and protocol helpers.

struct FollowResult {
    ok: bool,
    st: CellState,
    touched: SortedSet<ObjKey>,
}

struct CellViewData {
    opened: u8,
    st: Option<StateObj>,
    base: u8,
    end: u8,
    chain: Runs,
    ckpt: Option<(u8, u8)>,
    vers: SmallVec<[VerEntry; 4]>,
    touched: SortedSet<ObjKey>,
}

struct RecoverResult {
    ok: bool,
    st: CellState,
    touched: SortedSet<ObjKey>,
    ckpt: Option<(u8, u8)>,
}

struct OriginResult {
    ok: bool,
    ext: ExtMap,
    touched: SortedSet<ObjKey>,
}

fn newest_in(states: &[StateObj], e: u8) -> Option<&StateObj> {
    let mut best: Option<&StateObj> = None;
    for st in states {
        if st.e == e {
            match best {
                None => best = Some(st),
                Some(b) if st.n > b.n => best = Some(st),
                Some(_) => {}
            }
        }
    }
    best
}

fn opened_in(states: &[StateObj], rec: &Record) -> u8 {
    let mut best = 0u8;
    for st in states {
        if st.e > best {
            best = st.e;
        }
    }
    if best == 0 { rec.opened } else { best }
}

fn runs_in(states: &[StateObj], rec: &Record) -> Runs {
    let f = opened_in(states, rec);
    match newest_in(states, f) {
        Some(st) => st.runs,
        None => rec.runs,
    }
}

impl BucketModel {
    #[inline]
    pub const fn final_epoch(&self) -> u8 {
        self.max_takes + 1
    }

    #[inline]
    pub const fn ke(&self, e: u8) -> u8 {
        if self.rules.epoch_keys { e } else { 1 }
    }

    #[inline]
    pub const fn deleted(&self, rec: &Record) -> bool {
        rec.epoch == self.final_epoch()
    }

    #[inline]
    fn live_rec(&self, state: &State, b: u8) -> bool {
        state.head(b).is_some_and(|r| {
            !self.deleted(r) && matches!(r.kind, RecordKind::Root | RecordKind::Fork)
        })
    }

    #[inline]
    fn seg_at(&self, state: &State, b: u8, s: u8, e: u8) -> bool {
        e >= 1
            && e <= self.max_takes
            && s < self.segs
            && state.seg.get(&(b, s, self.ke(e))).is_some()
    }

    #[inline]
    fn seg_obj<'a>(&self, state: &'a State, b: u8, s: u8, ke: u8) -> Option<&'a SegObj> {
        if ke == 0 || ke > self.max_takes || s >= self.segs {
            return None;
        }
        state.seg.get(&(b, s, ke))
    }

    #[inline]
    fn ckpt_obj<'a>(&self, state: &'a State, b: u8, s: u8, ke: u8) -> Option<&'a CellState> {
        if ke == 0 || ke > self.max_takes || s >= self.segs {
            return None;
        }
        state.ckpt.get(&(b, s, ke))
    }

    fn obj_exists(&self, state: &State, k: ObjKey) -> bool {
        match k {
            ObjKey::Seg { cell, seg, ke } => self.seg_obj(state, cell, seg, ke).is_some(),
            ObjKey::Ckpt { cell, seg, ke } => self.ckpt_obj(state, cell, seg, ke).is_some(),
            ObjKey::State { cell, epoch, n } => {
                state.states.iter().any(|(c, st)| *c == cell && st.e == epoch && st.n == n)
            }
            ObjKey::Own { cell, epoch, seg, ext } => {
                state.own.contains(&OwnExt { b: cell, e: epoch, s: seg, x: ext })
            }
            ObjKey::Head { cell } => state.head(cell).is_some(),
        }
    }

    fn readable(&self, state: &State, x: ExtId, loc: Loc) -> bool {
        match loc {
            Loc::Own { cell, epoch, seg } => {
                state.own.contains(&OwnExt { b: cell, e: epoch, s: seg, x })
            }
            Loc::Seg { cell, seg, ke } => {
                self.seg_obj(state, cell, seg, ke).is_some_and(|o| runs_ext(o, x))
            }
        }
    }

    fn apply(&self, st: CellState, b: u8, s: u8, o: &SegObj) -> CellState {
        let at = Loc::Seg { cell: b, seg: s, ke: self.ke(o.epoch) };
        let ended = st.begun.is_some_and(|bg| o.commit == bg.commit);
        let held = if ended { None } else { st.begun };
        let mut ext = if ended {
            let bg = st.begun.expect("ended implies begun");
            st.ext.over(&bg.runs)
        } else {
            st.ext
        };
        if let Some(x) = o.ext {
            ext.put(x, at);
        }
        if let Some(x) = o.own {
            ext.put(x, Loc::Own { cell: b, epoch: o.epoch, seg: s });
        }
        if let Some(x) = o.free {
            ext.drop_key(x);
        }
        let begun = match o.cont {
            None => held,
            Some(c) => {
                let mut run = ExtMap::EMPTY;
                run.put(c.ext, at);
                match held {
                    None => Some(Begun { commit: c.commit, runs: run }),
                    Some(h) => Some(Begun { commit: h.commit, runs: h.runs.over(&run) }),
                }
            }
        };
        let (tip, hist, dup) = if o.commit != 0 {
            let cb = commit_bit(o.commit);
            (o.commit, st.hist | cb, st.dup || (st.hist & cb) != 0)
        } else {
            (st.tip, st.hist, st.dup)
        };
        CellState { ext, tip, next: st.next.max(o.next), through: s as i8, begun, hist, dup }
    }

    fn apply_all(&self, mut st: CellState, b: u8, ws: &[WalEntry]) -> CellState {
        for w in ws {
            st = self.apply(st, b, w.s, &w.o);
        }
        st
    }

    fn follow_chain(
        &self,
        state: &State,
        b: u8,
        mut st: CellState,
        from: u8,
        to: u8,
        chain: &Runs,
        mut touched: SortedSet<ObjKey>,
    ) -> FollowResult {
        for s in from..to {
            let epoch = chain.epochs[s as usize];
            let ke = self.ke(epoch);
            let Some(obj) = self.seg_obj(state, b, s, ke) else {
                return FollowResult { ok: false, st, touched };
            };
            st = self.apply(st, b, s, obj);
            touched.insert(ObjKey::Seg { cell: b, seg: s, ke });
        }
        FollowResult { ok: true, st, touched }
    }

    fn walk_end(&self, state: &State, b: u8, e: u8, from: u8) -> u8 {
        let to = if self.rules.contiguous_prefix {
            let mut k = from;
            while k < self.segs && self.seg_at(state, b, k, e) {
                k += 1;
            }
            k
        } else {
            let mut best = from;
            for s in from..self.segs {
                if self.seg_at(state, b, s, e) {
                    best = s + 1;
                }
            }
            best
        };
        let mut res = from;
        for k in (from + 1)..=to {
            let whole = !self.rules.acks_between_commits
                || (self.seg_at(state, b, k - 1, e)
                    && self.seg_obj(state, b, k - 1, self.ke(e)).is_some_and(|o| o.cont.is_none()));
            if whole {
                res = k;
            }
        }
        res
    }

    fn view_in(&self, state: &State, sts: &[StateObj], b: u8, rec: &Record) -> CellViewData {
        let f = opened_in(sts, rec);
        let st = newest_in(sts, f).cloned();
        let rn = runs_in(sts, rec);
        let base = match &st {
            None => rn.len,
            Some(s) => s.end,
        };
        let end = if f == 0 { 0 } else { self.walk_end(state, b, f, base) };
        let dropped = match &st {
            None => 0,
            Some(s) => s.dropped,
        };
        let mut vers: SmallVec<[VerEntry; 4]> = SmallVec::new();
        if let Some(s) = &st {
            for &v in &s.vers {
                if (dropped & commit_bit(v.id)) == 0 {
                    insert_ver(&mut vers, v);
                }
            }
        }
        if f != 0 {
            for q in base..end {
                if self.seg_at(state, b, q, f)
                    && let Some(ver) = self.seg_obj(state, b, q, self.ke(f)).and_then(|o| o.ver)
                    && (dropped & commit_bit(ver)) == 0
                {
                    insert_ver(&mut vers, VerEntry { id: ver, at: q });
                }
            }
        }
        let mut chain = rn;
        while chain.len < end {
            chain.push(f);
        }
        let mut touched = SortedSet::new();
        if let Some(s) = &st {
            touched.insert(ObjKey::State { cell: b, epoch: s.e, n: s.n });
        }
        let ckpt = st.as_ref().and_then(|s| s.ckpt);
        CellViewData { opened: f, st, base, end, chain, ckpt, vers, touched }
    }

    fn cell_view(&self, state: &State, b: u8) -> CellViewData {
        let sts = state.states_for_cell(b);
        let rec = state.head(b).expect("cell_view requires head[b]");
        self.view_in(state, &sts, b, rec)
    }

    fn collect_in(&self, state: &State, sts: &[StateObj], b: u8, rec: &Record) -> CellViewData {
        let mut v = self.view_in(state, sts, b, rec);
        if self.rules.collector_to_state_end {
            v.end = v.base;
            v.chain.truncate(v.base);
            v.vers = match &v.st {
                None => SmallVec::new(),
                Some(s) => s.vers.clone(),
            };
        }
        v
    }

    fn trusted_in(&self, sts: &[StateObj], rec: Option<&Record>) -> bool {
        let Some(r) = rec else {
            return false;
        };
        if self.deleted(r) {
            return false;
        }
        !self.rules.states_trusted || r.epoch == opened_in(sts, r)
    }

    fn trusted(&self, state: &State, b: u8) -> bool {
        let sts = state.states_for_cell(b);
        self.trusted_in(&sts, state.head(b))
    }

    fn reader_vers(&self, state: &State, b: u8) -> SmallVec<[VerEntry; 4]> {
        let Some(rec) = state.head(b) else {
            return SmallVec::new();
        };
        let sts = state.states_for_cell(b);
        let f = opened_in(&sts, rec);
        match newest_in(&sts, f) {
            None => SmallVec::new(),
            Some(st) => st.vers.clone(),
        }
    }

    fn version_decided(&self, state: &State, v: (u8, u8)) -> bool {
        match state.head(v.0) {
            None => true,
            Some(r) => self.deleted(r) || self.trusted(state, v.0),
        }
    }

    fn version_gone(&self, state: &State, v: (u8, u8)) -> bool {
        match state.head(v.0) {
            None => true,
            Some(r) => {
                self.deleted(r)
                    || (self.trusted(state, v.0)
                        && !self.reader_vers(state, v.0).iter().any(|x| x.id == v.1))
            }
        }
    }

    fn newest_ckpt_to(&self, state: &State, b: u8, at: u8) -> Option<(u8, u8)> {
        let mut best: Option<(u8, u8)> = None;
        for &((cell, s, e), _) in state.ckpt.iter() {
            if cell == b && s <= at && s < self.segs && e >= 1 && e <= self.max_takes {
                let cand = (s, e);
                match best {
                    None => best = Some(cand),
                    Some(cur) if cand > cur => best = Some(cand),
                    Some(_) => {}
                }
            }
        }
        best
    }

    fn chain_to(&self, state: &State, b: u8, at: u8) -> Runs {
        let sts = state.states_for_cell(b);
        let rec = state.head(b).expect("chain_to requires head[b]");
        let rn = runs_in(&sts, rec);
        let opened = opened_in(&sts, rec);
        let mut chain = Runs::EMPTY;
        for s in 0..=at {
            let e = if s < rn.len { rn.epochs[s as usize] } else { opened };
            chain.push(e);
        }
        chain
    }

    fn runs_touched(&self, state: &State, b: u8) -> SortedSet<ObjKey> {
        let mut t = SortedSet::new();
        if let Some(rec) = state.head(b) {
            let sts = state.states_for_cell(b);
            let f = opened_in(&sts, rec);
            if let Some(st) = newest_in(&sts, f) {
                t.insert(ObjKey::State { cell: b, epoch: st.e, n: st.n });
            }
        }
        t
    }

    fn state_at(&self, state: &State, b: u8, at: u8) -> FollowResult {
        let Some(rec) = state.head(b) else {
            return FollowResult { ok: false, st: CellState::FRESH, touched: SortedSet::new() };
        };
        let mut t = self.runs_touched(state, b);
        if let Some((cs, ce)) = self.newest_ckpt_to(state, b, at) {
            let k = ObjKey::Ckpt { cell: b, seg: cs, ke: ce };
            let ck_st =
                *self.ckpt_obj(state, b, cs, ce).expect("newest_ckpt_to guarantees ckpt exists");
            t.insert(k);
            let chain = self.chain_to(state, b, at);
            self.follow_chain(state, b, ck_st, cs + 1, at + 1, &chain, t)
        } else if let Some((op, oat)) = rec.origin {
            let p = self.state_at(state, op, oat);
            if !p.ok {
                return p;
            }
            let mut touched = p.touched;
            touched.insert(ObjKey::Head { cell: b });
            touched.extend_from_slice(t.as_slice());
            let chain = self.chain_to(state, b, at);
            self.follow_chain(state, b, CellState::inherit(&p.st), 0, at + 1, &chain, touched)
        } else {
            t.insert(ObjKey::Head { cell: b });
            let chain = self.chain_to(state, b, at);
            self.follow_chain(state, b, CellState::FRESH, 0, at + 1, &chain, t)
        }
    }

    fn recover_view(
        &self,
        state: &State,
        b: u8,
        origin: Option<(u8, u8)>,
        v: &CellViewData,
    ) -> RecoverResult {
        let lost = || RecoverResult {
            ok: false,
            st: CellState::FRESH,
            touched: SortedSet::new(),
            ckpt: None,
        };
        let mut res = if let Some((cs, ce)) = v.ckpt {
            let ke = self.ke(ce);
            let Some(&ck_st) = self.ckpt_obj(state, b, cs, ke) else {
                return lost();
            };
            let mut t = SortedSet::new();
            t.insert(ObjKey::Ckpt { cell: b, seg: cs, ke });
            self.follow_chain(state, b, ck_st, cs + 1, v.end, &v.chain, t)
        } else if let Some((op, oat)) = origin {
            let p = self.state_at(state, op, oat);
            if !p.ok {
                return lost();
            }
            self.follow_chain(state, b, CellState::inherit(&p.st), 0, v.end, &v.chain, p.touched)
        } else {
            self.follow_chain(state, b, CellState::FRESH, 0, v.end, &v.chain, SortedSet::new())
        };
        res.touched.extend_from_slice(v.touched.as_slice());
        RecoverResult { ok: res.ok, st: res.st, touched: res.touched, ckpt: v.ckpt }
    }

    fn recover(&self, state: &State, b: u8, origin: Option<(u8, u8)>) -> RecoverResult {
        let v = self.cell_view(state, b);
        self.recover_view(state, b, origin, &v)
    }

    fn anc_mask(&self, state: &State, mut t: u8) -> u8 {
        let mut mask = 0u8;
        while t != 0 {
            mask |= commit_bit(t);
            t = state.commits[(t - 1) as usize].parent;
        }
        mask
    }

    fn own_start(&self, state: &State, b: u8, mut t: u8) -> u8 {
        while t != 0 && state.commits[(t - 1) as usize].cell == b {
            t = state.commits[(t - 1) as usize].parent;
        }
        t
    }

    fn made_by(&self, state: &State, mut t: u8) -> SmallVec<[ExtId; MAX_EXTS]> {
        let mut path: SmallVec<[u8; MAX_COMMITS]> = SmallVec::new();
        while t != 0 {
            path.push(t);
            t = state.commits[(t - 1) as usize].parent;
        }
        let mut held: SmallVec<[ExtId; MAX_EXTS]> = SmallVec::new();
        for &cid in path.iter().rev() {
            let c = &state.commits[(cid - 1) as usize];
            for &x in &c.seals {
                if let Err(pos) = held.binary_search(&x) {
                    held.insert(pos, x);
                }
            }
            if let Some(f) = c.free
                && let Ok(pos) = held.binary_search(&f)
            {
                held.remove(pos);
            }
        }
        held
    }

    fn view(&self, state: &State, h: u8, b: u8) -> CellState {
        let s = state.ses(h, b).expect("view requires session");
        self.apply_all(s.st, b, state.wal_of(h, b))
    }

    #[inline]
    fn counts(&self, state: &State, s: &Session, b: u8) -> bool {
        state.taking(s, b) || !self.rules.head_swap
    }

    #[inline]
    fn may_ack(&self, s: &Session) -> bool {
        !self.rules.state_before_ack || !s.lazy || s.sput.is_some_and(|p| p.landed)
    }

    #[inline]
    fn counts_first(&self, s: &Session) -> bool {
        s.lazy && s.sput.is_some_and(|p| p.landed)
    }

    fn ack_prefix(&self, state: &State, h: u8, b: u8) -> u8 {
        let s = state.ses(h, b).expect("ack_prefix requires session");
        let ws = state.wal_of(h, b);
        let mut best = 0u8;
        for (idx, w) in ws.iter().enumerate() {
            if (s.done & bit(w.s)) == 0 {
                break;
            }
            if w.o.cont.is_none() || !self.rules.acks_between_commits {
                best = (idx + 1) as u8;
            }
        }
        best
    }

    fn state_of(&self, s: &Session, ck: Option<(u8, u8)>) -> StateObj {
        StateObj {
            e: s.epoch,
            n: s.sn,
            end: s.end,
            runs: s.runs,
            ckpt: ck,
            vers: s.vers.clone(),
            dropped: if self.rules.dropped_named { s.dropped } else { 0 },
        }
    }

    fn started(&self, state: &State, mut s: Session, b: u8) -> Session {
        if let Some((cs, ce)) = s.hckpt {
            match self.ckpt_obj(state, b, cs, self.ke(ce)) {
                None => {
                    s.pc = SessionPc::Stopped;
                }
                Some(&ck_st) => {
                    s.pc = SessionPc::Read;
                    s.st = ck_st;
                    s.at = cs + 1;
                }
            }
        } else if let Some((op, oat)) = s.origin {
            let p = self.state_at(state, op, oat);
            if p.ok {
                s.pc = SessionPc::Read;
                s.st = CellState::inherit(&p.st);
                s.at = 0;
            } else {
                s.pc = SessionPc::Stopped;
            }
        } else {
            s.pc = SessionPc::Read;
            s.st = CellState::FRESH;
            s.at = 0;
        }
        s
    }

    fn claimable(&self, state: &State, h: u8, b: u8, rec: Option<&Record>) -> bool {
        if let Some(s) = state.ses(h, b)
            && s.pc != SessionPc::Stopped
        {
            return false;
        }
        if state.host.makings.iter().any(|&(mh, m)| mh == h && m.b == b) {
            return false;
        }
        let Some(r) = rec else {
            return false;
        };
        if self.deleted(r) || !matches!(r.kind, RecordKind::Root | RecordKind::Fork) {
            return false;
        }
        !self.rules.tokens || r.token <= state.host.tok[h as usize][(b - 1) as usize]
    }

    #[allow(clippy::too_many_arguments)]
    fn local_session(
        &self,
        state: &State,
        h: u8,
        b: u8,
        origin: Option<(u8, u8)>,
        st: CellState,
        g: u8,
        rec: Record,
        unmade: bool,
    ) -> Session {
        let next = if self.rules.epoch_sequences { st.next.max((1, 0)) } else { st.next };
        Session {
            gen_id: g,
            pc: SessionPc::Ready,
            epoch: 1,
            token: state.host.tok[h as usize][(b - 1) as usize],
            origin,
            from: 0,
            st,
            at: 0,
            end: 0,
            runs: Runs::EMPTY,
            chain: Runs::EMPTY,
            hckpt: None,
            seq: 0,
            next,
            up: 0,
            done: 0,
            open: SmallVec::new(),
            ckpt_through: -1,
            ckpt_put: None,
            durable: Some(0),
            vers: SmallVec::new(),
            dropped: 0,
            pdrops: 0,
            get: None,
            sn: 0,
            sput: None,
            dirty: false,
            rec,
            unmade,
            lazy: false,
        }
    }

    fn forking_record(&self, q: &Proc) -> Record {
        let kind = if self.rules.forks_pending { RecordKind::Forking } else { RecordKind::Fork };
        let mut r = Record::new(kind, q.og, q.o, q.bs);
        r.ver = q.v;
        if q.lg > 0 {
            r.epoch = 1;
            r.holder = q.lg;
            r.token = q.tk;
            r.opened = 1;
        }
        r
    }

    fn restamp(rs: &[WalEntry], mut q: u8, e: u8, mut next: (u8, u8)) -> Vec<WalEntry> {
        let mut out = Vec::with_capacity(rs.len());
        for w in rs {
            let mut o = w.o;
            o.epoch = e;
            o.next = o.next.max(next);
            out.push(WalEntry { s: q, o });
            q += 1;
            next = o.next;
        }
        out
    }

    fn cuts(&self, state: &State, h: u8, b: u8) -> SmallVec<[u8; MAX_SEGS + 1]> {
        let ws = state.wal_of(h, b);
        let len = ws.len();
        if !self.can.cut {
            let mut out = SmallVec::new();
            out.push(len as u8);
            return out;
        }
        let up = match state.ses(h, b) {
            None => len,
            Some(s) => match s.durable {
                None => len,
                Some(dur) => {
                    let mask = s.up | dur;
                    let mut best = 0usize;
                    for (idx, w) in ws.iter().enumerate() {
                        if (mask & bit(w.s)) != 0 {
                            best = idx + 1;
                        }
                    }
                    best
                }
            },
        };
        let whole = |k: usize| k == 0 || ws[k - 1].o.cont.is_none();
        let mut lo = len;
        for k in up..=len {
            if whole(k) {
                lo = k;
                break;
            }
        }
        let mut out = SmallVec::new();
        for k in lo..=len {
            if whole(k) || !self.rules.whole_commits_kept {
                out.push(k as u8);
            }
        }
        out
    }

    fn listing(&self, state: &State, c: u8) -> SortedSet<ObjKey> {
        let mut out = Vec::new();
        for ((b, s, e), _) in state.seg.iter() {
            let (b, s, e) = (*b, *s, *e);
            if b == c && s < self.segs && e >= 1 && e <= self.max_takes {
                out.push(ObjKey::Seg { cell: c, seg: s, ke: e });
            }
        }
        for &o in state.own.iter() {
            if o.b == c {
                out.push(ObjKey::Own { cell: o.b, epoch: o.e, seg: o.s, ext: o.x });
            }
        }
        for &((b, s, e), _) in state.ckpt.iter() {
            if b == c && s < self.segs && e >= 1 && e <= self.max_takes {
                out.push(ObjKey::Ckpt { cell: c, seg: s, ke: e });
            }
        }
        for (b, st) in state.states.iter() {
            if *b == c {
                out.push(ObjKey::State { cell: c, epoch: st.e, n: st.n });
            }
        }
        if state.head(c).is_some() {
            out.push(ObjKey::Head { cell: c });
        }
        SortedSet::from_vec(out)
    }

    fn refs_under(state: &State, c: u8) -> SortedSet<Ref> {
        SortedSet::from_vec(state.refs.iter().copied().filter(|r| r.p == c).collect())
    }

    fn origin_state(&self, state: &State, p: u8, at: u8) -> OriginResult {
        let r = self.state_at(state, p, at);
        OriginResult {
            ok: r.ok,
            ext: r.st.ext,
            touched: if self.rules.origins_kept { r.touched } else { SortedSet::new() },
        }
    }

    fn ref_origins(&self, state: &State, rs: &SortedSet<Ref>) -> (SortedSet<KeptState>, bool) {
        let mut points: Vec<(u8, u8)> = rs.iter().map(|r| (r.p, r.at)).collect();
        points.sort_unstable();
        points.dedup();
        let mut pts = Vec::new();
        let mut lost = false;
        for (p, at) in points {
            let orig = self.origin_state(state, p, at);
            if orig.ok {
                pts.push(KeptState { ext: orig.ext, touched: orig.touched });
            } else if rs.iter().any(|r| r.p == p && r.at == at && self.live_rec(state, r.c)) {
                lost = true;
            }
        }
        (SortedSet::from_vec(pts), lost)
    }

    /// Evaluates `WriterCleanPlan(h, b)` and returns `(pend, used_pre)` when enabled.
    fn writer_clean_plan(&self, state: &State, h: u8, b: u8) -> Option<(CleanPend, bool)> {
        if !self.can.writer_clean || state.clean_pend.is_some() {
            return None;
        }
        let s = state.ses(h, b)?;
        if s.pc != SessionPc::Ready || s.lazy {
            return None;
        }
        let uncounted = !self.rules.writer_counts && s.sput.is_some();
        let counted = s.sput.is_none() && s.sn > 0;
        let st = if uncounted {
            StateObj {
                e: s.epoch,
                n: s.sput.expect("uncounted implies sput").n,
                end: s.end,
                runs: s.runs,
                ckpt: s.hckpt,
                vers: s.vers.clone(),
                dropped: s.dropped,
            }
        } else if counted {
            let sts = state.states_for_cell(b);
            newest_in(&sts, s.epoch).cloned()?
        } else {
            return None;
        };

        let mut chain = st.runs;
        while chain.len < st.end {
            chain.push(s.epoch);
        }
        let mut v_touched = SortedSet::new();
        v_touched.insert(ObjKey::State { cell: b, epoch: st.e, n: st.n });
        let v = CellViewData {
            opened: s.epoch,
            st: Some(st.clone()),
            base: st.end,
            end: st.end,
            chain,
            ckpt: st.ckpt,
            vers: st.vers.clone(),
            touched: v_touched,
        };
        let cur = self.recover_view(state, b, s.origin, &v);
        if !cur.ok {
            return None;
        }

        let pre_opt =
            if !self.rules.writer_lists_after { state.host.clean_pre.get(&(h, b)) } else { None };
        let used_pre = pre_opt.is_some();
        let listed_refs = match pre_opt {
            Some(rs) => rs.clone(),
            None => Self::refs_under(state, b),
        };

        let mut orig_ats: SmallVec<[u8; 8]> = SmallVec::new();
        for ver in &st.vers {
            if !orig_ats.contains(&ver.at) {
                orig_ats.push(ver.at);
            }
        }
        for r in listed_refs.iter() {
            if !orig_ats.contains(&r.at) {
                orig_ats.push(r.at);
            }
        }

        let mut origs: SmallVec<[FollowResult; 4]> = SmallVec::new();
        for &at in &orig_ats {
            let r = self.state_at(state, b, at);
            if !r.ok {
                return None;
            }
            origs.push(r);
        }

        let orig_touched = if self.rules.writer_keeps_recovery {
            let mut tv = Vec::new();
            for r in &origs {
                tv.extend_from_slice(r.touched.as_slice());
            }
            SortedSet::from_vec(tv)
        } else {
            SortedSet::new()
        };
        let kept = orig_touched.iter().any(|k| !cur.touched.contains(k));
        let mut touched = cur.touched;
        touched.extend_from_slice(orig_touched.as_slice());

        let mut named_vec = Vec::new();
        let mut push_ext = |ext: &ExtMap| {
            for &(x, loc) in ext.as_slice() {
                match loc {
                    Loc::Seg { cell, seg, ke } => {
                        named_vec.push(ObjKey::Seg { cell, seg, ke });
                    }
                    Loc::Own { cell, epoch, seg } => {
                        named_vec.push(ObjKey::Own { cell, epoch, seg, ext: x });
                    }
                }
            }
        };
        push_ext(&cur.st.ext);
        for r in &origs {
            push_ext(&r.st.ext);
        }
        let named = SortedSet::from_vec(named_vec);

        let ahead = |q: u8, e: u8| e >= s.epoch && q >= st.end;
        let ckpt_ahead = |q: u8, e: u8| e >= s.epoch && st.ckpt.is_none_or(|ck| ck < (q, e));
        let state_ahead = |e: u8, n: u8| e > s.epoch || (e == s.epoch && n >= st.n);

        let listing = self.listing(state, b);
        let mut doomed = Vec::new();
        for &k in listing.iter() {
            let is_doomed = match k {
                ObjKey::Ckpt { seg, ke, .. } => !touched.contains(&k) && !ckpt_ahead(seg, ke),
                ObjKey::Seg { seg, ke, .. } => {
                    !ahead(seg, ke) && !touched.contains(&k) && !named.contains(&k)
                }
                ObjKey::Own { epoch, seg, .. } => !named.contains(&k) && !ahead(seg, epoch),
                ObjKey::State { epoch, n, .. } => !touched.contains(&k) && !state_ahead(epoch, n),
                ObjKey::Head { .. } => false,
            };
            if is_doomed {
                doomed.push(k);
            }
        }
        if doomed.is_empty() {
            return None;
        }
        Some((
            CleanPend { b, e: s.epoch, sn: st.n, d: SortedSet::from_vec(doomed), kept },
            used_pre,
        ))
    }

    /// Checks the action property `NamedEpochsStay` on a transition `last -> next`.
    fn named_epochs_stay_step(&self, last: &State, next: &State) -> bool {
        for b in 1..=self.num_cells {
            let (Some(r1), Some(r2)) = (last.head(b), next.head(b)) else {
                continue;
            };
            let s1 = last.states_for_cell(b);
            let s2 = next.states_for_cell(b);
            if self.trusted_in(&s1, Some(r1)) && self.trusted_in(&s2, Some(r2)) {
                let rn1 = runs_in(&s1, r1);
                let rn2 = runs_in(&s2, r2);
                if rn1.len > rn2.len || rn1.as_slice() != &rn2.as_slice()[..rn1.len as usize] {
                    return false;
                }
            }
        }
        true
    }
}

// -----------------------------------------------------------------------------
// Invariants (all 17 state invariants + `NothingRelocatedFreed`).

impl State {
    /// `NothingNeededGone` from `Bucket.tla`.
    pub fn nothing_needed_gone(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            if !m.live_rec(self, b) {
                continue;
            }
            let rec = self.head(b).expect("live_rec guarantees head");
            let r = m.recover(self, b, rec.origin);
            if !r.ok {
                return false;
            }
            for &(x, loc) in r.st.ext.as_slice() {
                if !m.readable(self, x, loc) {
                    return false;
                }
            }
            let cv = m.cell_view(self, b);
            for v in &cv.vers {
                let vr = m.state_at(self, b, v.at);
                if !vr.ok {
                    return false;
                }
                for &(x, loc) in vr.st.ext.as_slice() {
                    if !m.readable(self, x, loc) {
                        return false;
                    }
                }
            }
            for h in 0..m.num_hosts {
                if let Some(s) = self.ses(h, b)
                    && s.pc == SessionPc::Ready
                    && self.taking(s, b)
                {
                    let view = m.view(self, h, b);
                    for &(x, loc) in s.st.ext.as_slice() {
                        if view.ext.contains_key(x) && !m.readable(self, x, loc) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    /// `KeysWrittenOnce` from `Bucket.tla`.
    #[inline]
    pub fn keys_written_once(&self) -> bool {
        !self.keys_written_twice
    }

    /// `HistoriesOwn` from `Bucket.tla`.
    pub fn histories_own(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            if !m.live_rec(self, b) {
                continue;
            }
            let rec = self.head(b).expect("live_rec guarantees head");
            let r = m.recover(self, b, rec.origin);
            if r.ok
                && (m.own_start(self, b, r.st.tip) != rec.base
                    || r.st.dup
                    || r.st.hist != m.anc_mask(self, r.st.tip)
                    || !r.st.ext.keys_equal(&m.made_by(self, r.st.tip)))
            {
                return false;
            }
            let cv = m.cell_view(self, b);
            for v in &cv.vers {
                let vr = m.state_at(self, b, v.at);
                if vr.ok
                    && (vr.st.tip != v.id
                        || vr.st.dup
                        || vr.st.hist != m.anc_mask(self, v.id)
                        || !vr.st.ext.keys_equal(&m.made_by(self, v.id)))
                {
                    return false;
                }
            }
        }
        true
    }

    /// `VersionsStay` from `Bucket.tla`.
    pub fn versions_stay(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            let Some(rec) = self.head(b) else {
                continue;
            };
            if m.deleted(rec) {
                continue;
            }
            let ack = self.acked[(b - 1) as usize];
            if ack == 0 {
                continue;
            }
            let cv = m.cell_view(self, b);
            for t in 1..self.next_tag {
                if (ack & commit_bit(t)) == 0 {
                    continue;
                }
                let c = &self.commits[(t - 1) as usize];
                if c.ver && c.cell == b && !c.asked && !cv.vers.iter().any(|v| v.id == t) {
                    return false;
                }
            }
        }
        true
    }

    /// `DropsStay` from `Bucket.tla`.
    pub fn drops_stay(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            let Some(rec) = self.head(b) else {
                continue;
            };
            if m.deleted(rec) {
                continue;
            }
            let cv = m.cell_view(self, b);
            for t in 1..self.next_tag {
                let c = &self.commits[(t - 1) as usize];
                if c.dropped && c.cell == b && cv.vers.iter().any(|v| v.id == t) {
                    return false;
                }
            }
        }
        true
    }

    /// `NoAckedLost` from `Bucket.tla`.
    pub fn no_acked_lost(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            if !m.live_rec(self, b) {
                continue;
            }
            let ack = self.acked[(b - 1) as usize];
            if ack == 0 {
                continue;
            }
            let rec = self.head(b).expect("live_rec guarantees head");
            let r = m.recover(self, b, rec.origin);
            if r.ok && (ack & !m.anc_mask(self, r.st.tip)) != 0 {
                return false;
            }
            for h in 0..m.num_hosts {
                if let Some(s) = self.ses(h, b)
                    && s.pc == SessionPc::Ready
                    && self.taking(s, b)
                {
                    let view = m.view(self, h, b);
                    if (ack & !m.anc_mask(self, view.tip)) != 0 {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// `MakingsKept` from `Bucket.tla`.
    pub fn makings_kept(&self, m: &BucketModel) -> bool {
        if m.can.disk {
            return true;
        }
        for c in 1..=m.num_cells {
            if self.taken[(c - 1) as usize] != -1 && self.head(c).is_none() && !self.is_gone(c) {
                let kept = (0..m.num_hosts).any(|h| {
                    self.ses(h, c).is_some()
                        || self.host.makings.iter().any(|&(mh, mk)| mh == h && mk.b == c)
                        || self.host.proc.get(&h).is_some_and(|p| p.b == c)
                });
                if !kept {
                    return false;
                }
            }
            if let Some(rec) = self.head(c)
                && !m.deleted(rec)
                && rec.kind == RecordKind::Forking
                && rec.holder != 0
                && !(0..m.num_hosts).any(|h| self.host.proc.get(&h).is_some_and(|p| p.b == c))
            {
                return false;
            }
        }
        true
    }

    /// `NoIdTwice` from `Bucket.tla`.
    #[inline]
    pub fn no_id_twice(&self) -> bool {
        !self.twice
    }

    /// `HeadsCurrent` from `Bucket.tla`.
    pub fn heads_current(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            if let Some(rec) = self.head(b)
                && !m.deleted(rec)
                && (rec.token as i8) < self.taken[(b - 1) as usize]
            {
                return false;
            }
        }
        true
    }

    /// `DeletedOnlyByDeletes` from `Bucket.tla`.
    pub fn deleted_only_by_deletes(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            if let Some(rec) = self.head(b)
                && m.deleted(rec)
                && self.host.makers.iter().any(|&(_, mk)| mk == rec.maker)
                && !self.host.doomed.contains(&rec.maker)
            {
                return false;
            }
        }
        true
    }

    /// `OneMaker` from `Bucket.tla`.
    pub fn one_maker(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            let live_makers = self
                .host
                .makers
                .iter()
                .filter(|&&(cell, mk)| cell == b && !self.host.doomed.contains(&mk))
                .count();
            if live_makers > 1 {
                return false;
            }
        }
        true
    }

    /// `NothingRelocatedFreed` from `Bucket.tla` (violated by `ReachesRelocatedFreed`).
    pub fn nothing_relocated_freed(&self, m: &BucketModel) -> bool {
        self.relocated.iter().all(|&k| m.obj_exists(self, k))
    }

    /// `NoErrors` from `Bucket.tla`.
    #[inline]
    pub fn no_errors(&self) -> bool {
        self.errors == 0
    }

    /// `ReferencesNamed` from `Bucket.tla`.
    pub fn references_named(&self, m: &BucketModel) -> bool {
        for r in self.refs.iter() {
            let named_by_head = self.head(r.c).is_some_and(|rec| rec.origin == Some((r.p, r.at)));
            let named_by_proc = (0..m.num_hosts).any(|h| {
                self.host.proc.get(&h).is_some_and(|p| {
                    p.op == ProcOp::Restore && p.b == r.c && p.og == Some((r.p, r.at))
                })
            });
            if !named_by_head && !named_by_proc && !self.marked.contains(r) {
                return false;
            }
        }
        true
    }

    /// `ReferencesRetiredMarked` from `Bucket.tla`.
    pub fn references_retired_marked(&self) -> bool {
        self.refs.iter().all(|r| !self.retired.contains(r) || self.marked.contains(r))
    }

    /// `RemovedStayGone` from `Bucket.tla`.
    pub fn removed_stay_gone(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            if self.is_gone(b)
                && let Some(rec) = self.head(b)
                && !m.deleted(rec)
            {
                return false;
            }
        }
        true
    }

    /// `DeletedUntaken` from `Bucket.tla`.
    pub fn deleted_untaken(&self, m: &BucketModel) -> bool {
        for h in 0..m.num_hosts {
            for b in 1..=m.num_cells {
                if let Some(s) = self.ses(h, b)
                    && s.pc == SessionPc::Ready
                    && self.taking(s, b)
                    && !self.head(b).is_some_and(|rec| !m.deleted(rec))
                {
                    return false;
                }
            }
        }
        true
    }

    /// `ReferencesStand` from `Bucket.tla`.
    pub fn references_stand(&self, m: &BucketModel) -> bool {
        for b in 1..=m.num_cells {
            if m.live_rec(self, b)
                && let Some((p, at)) = self.head(b).and_then(|r| r.origin)
                && !self.refs.contains(&Ref { p, at, c: b })
            {
                return false;
            }
        }
        true
    }
}

// -----------------------------------------------------------------------------
// Transitions and `Model` implementation.

impl BucketModel {
    fn claim_as(&self, last: &State, next: &mut State, h: u8, b: u8, rec: Record) {
        let e = rec.epoch + 1;
        let sts = last.states_for_cell(b);
        let f = opened_in(&sts, &rec);
        let fresh = f == 0;
        let g = last.gen_id + 1;
        let tk = last.host.tok[h as usize][(b - 1) as usize];
        let s = Session {
            gen_id: g,
            pc: SessionPc::Walk,
            epoch: e,
            token: tk,
            origin: rec.origin,
            from: f,
            st: CellState::FRESH,
            at: 0,
            end: 0,
            runs: Runs::EMPTY,
            chain: Runs::EMPTY,
            hckpt: None,
            seq: 0,
            next: (0, 0),
            up: 0,
            done: 0,
            open: SmallVec::new(),
            ckpt_through: -1,
            ckpt_put: None,
            durable: None,
            vers: SmallVec::new(),
            dropped: 0,
            pdrops: 0,
            get: None,
            sn: 0,
            sput: None,
            dirty: false,
            rec,
            unmade: false,
            lazy: false,
        };
        let mut new_rec = rec;
        new_rec.epoch = e;
        new_rec.token = tk;
        new_rec.holder = g;
        if fresh {
            new_rec.opened = e;
        }
        next.set_head(b, Some(new_rec));
        let ses_val = if fresh { self.started(last, s, b) } else { s };
        next.set_ses(h, b, ses_val);
        let tk_i8 = tk as i8;
        if tk_i8 > next.taken[(b - 1) as usize] {
            next.taken[(b - 1) as usize] = tk_i8;
        }
        next.gen_id = g;
        next.takes = last.takes + 1;
    }

    fn opened(&self, last: &State, next: &mut State, h: u8, b: u8, mut s: Session) {
        let floor = if self.rules.epoch_sequences { (s.epoch, 0) } else { (0, 0) };
        let nxt = s.st.next.max(floor);
        let ws = last.wal_of(h, b);
        let base = if ws.is_empty() {
            0
        } else {
            last.commits[(seg_commit(&ws[0].o) - 1) as usize].parent
        };
        let mut follows = false;
        let mut k = 0usize;
        let mut cur_tip = base;
        for j in 0..=ws.len() {
            if j > 0 && ws[j - 1].o.commit != 0 {
                cur_tip = ws[j - 1].o.commit;
            }
            if cur_tip == s.st.tip {
                follows = true;
                k = j;
                break;
            }
        }
        let a_slice = &ws[..k];
        let rs = &ws[k..];
        let keep = !rs.is_empty() && (follows || !self.rules.wal_follows);
        let new_wal = if keep { Self::restamp(rs, s.seq, s.epoch, nxt) } else { Vec::new() };
        if (self.rules.epoch_sequences && !s.lazy && !last.taking(&s, b))
            || (s.seq as usize + new_wal.len() > self.segs as usize)
        {
            s.pc = SessionPc::Stopped;
            next.set_ses(h, b, s);
        } else if self.apply_all(s.st, b, &new_wal).begun.is_some() {
            s.pc = SessionPc::Stopped;
            next.set_ses(h, b, s);
            next.errors |= ERR_LOG_ENDS_IN_COMMIT;
        } else {
            let st_tip = s.st.tip;
            let dur_mask = new_wal.iter().fold(0u8, |acc, w| acc | bit(w.s));
            let final_next = new_wal.last().map_or(nxt, |w| w.o.next);
            s.pc = SessionPc::Ready;
            s.durable = Some(dur_mask);
            s.seq += new_wal.len() as u8;
            s.next = final_next;
            next.set_wal(h, b, new_wal);
            next.acked[(b - 1) as usize] |= commits_of(a_slice);
            next.set_ses(h, b, s);
            let tip_in_ws_or_base =
                st_tip == base || (st_tip != 0 && (commits_of(ws) & commit_bit(st_tip)) != 0);
            if !rs.is_empty() && !keep && tip_in_ws_or_base {
                next.errors |= ERR_WAL_DIVERGED;
            }
        }
    }

    fn ack_apply_with(
        &self,
        last: &State,
        next: &mut State,
        h: u8,
        b: u8,
        g: AckGetState,
        recorded: bool,
    ) {
        let s = last.ses(h, b).expect("ack_apply_with requires session");
        let ws = last.wal_of(h, b);
        let first = g.first && s.lazy && s.sput.is_some();
        let cur_prefix = self.ack_prefix(last, h, b);
        if cur_prefix > g.n {
            next.seen |= SEEN_LANDED_AFTER_GET;
        }
        if !g.ok {
            next.stop_ses(h, b);
            next.seen |= SEEN_ACK_REFUSED;
            return;
        }
        let n = if self.rules.prefix_before_get { g.n } else { cur_prefix } as usize;
        let p = &ws[..n];
        let mut s2 = s.clone();
        s2.st = self.apply_all(s.st, b, p);
        s2.end = p[n - 1].s + 1;
        for w in p {
            s2.chain.push(w.o.epoch);
        }
        if self.rules.versions_acked {
            for w in p {
                if let Some(ver) = w.o.ver
                    && (s.dropped & commit_bit(ver)) == 0
                {
                    insert_ver(&mut s2.vers, VerEntry { id: ver, at: w.s });
                    s2.dirty = true;
                }
            }
        }
        s2.get = None;
        s2.lazy = s.lazy && !first;
        if first {
            s2.sput = None;
        }
        if recorded {
            next.set_wal(h, b, ws[n..].to_vec());
            next.set_ses(h, b, s2);
        } else {
            s2.pc = SessionPc::Stopped;
            next.set_ses(h, b, s2);
            next.seen |= SEEN_ACK_UNRECORDED;
        }
        next.acked[(b - 1) as usize] |= commits_of(p);
        if first {
            let drops = s.sput.expect("first implies sput").drops;
            for t in 1..next.next_tag {
                if (drops & commit_bit(t)) != 0 {
                    next.commits[(t - 1) as usize].dropped = true;
                }
            }
            next.seen |= SEEN_ACK_OPENED;
        }
    }

    fn ended(&self, next: &mut State, h: u8, b: u8) {
        let final_ep = self.final_epoch();
        match next.head_copy(b) {
            None => {
                let mut r = Record::new(RecordKind::Fork, None, Maker::Deletion { host: h }, 0);
                r.epoch = final_ep;
                next.set_head(b, Some(r));
            }
            Some(mut r) => {
                r.epoch = final_ep;
                r.token = 0;
                r.holder = 0;
                next.set_head(b, Some(r));
            }
        }
    }
}

impl Model for BucketModel {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        assert!(
            (1..=MAX_HOSTS as u8).contains(&self.num_hosts),
            "num_hosts must be in 1..={MAX_HOSTS}"
        );
        assert!(
            (1..=MAX_CELLS as u8).contains(&self.num_cells),
            "num_cells must be in 1..={MAX_CELLS}"
        );
        assert!((1..=self.num_cells).contains(&self.root), "root must be in 1..=num_cells");
        assert!((1..=MAX_SEGS as u8).contains(&self.segs), "segs must be in 1..={MAX_SEGS}");
        assert!(self.max_takes as usize <= MAX_EPOCHS, "max_takes must be <= {MAX_EPOCHS}");
        assert!(self.max_commits as usize <= MAX_COMMITS, "max_commits must be <= {MAX_COMMITS}");
        assert!(self.max_mints as usize <= MAX_EXTS, "max_mints must be <= {MAX_EXTS}");
        assert!(self.max_passes as usize <= MAX_PASSES, "max_passes must be <= {MAX_PASSES}");

        let mut head = [None; MAX_CELLS];
        head[(self.root - 1) as usize] =
            Some(Record::new(RecordKind::Root, None, Maker::Root(self.root), 0));
        let mut makers = SortedSet::new();
        makers.insert((self.root, Maker::Root(self.root)));

        vec![State {
            host: HostPart {
                ses: SortedMap::new(),
                wal: SortedMap::new(),
                proc: SortedMap::new(),
                makings: SortedSet::new(),
                tok: [[0; MAX_CELLS]; MAX_HOSTS],
                head,
                sinflight: SortedSet::new(),
                inflight: SortedSet::new(),
                makers,
                doomed: SortedSet::new(),
                gc: Box::new([]),
                clean_pre: SortedMap::new(),
            },
            clean_pend: None,
            seg: SortedMap::new(),
            own: SortedSet::new(),
            ckpt: SortedMap::new(),
            states: SortedSet::new(),
            refs: SortedSet::new(),
            marked: SortedSet::new(),
            retired: SortedSet::new(),
            written: SortedMap::new(),
            commits: Box::new([]),
            relocated: SortedSet::new(),
            minted: SortedSet::new(),
            acked: [0; MAX_CELLS],
            taken: [-1; MAX_CELLS],
            placed: [0; MAX_CELLS],
            gone: 0,
            next_tag: 1,
            twice: false,
            keys_written_twice: false,
            errors: 0,
            seen: 0,
            gen_id: 0,
            takes: 0,
            passes: 0,
            places: 0,
            crashes: 0,
            mints: 0,
            named_epochs_stay_violated: false,
            num_hosts: self.num_hosts,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        // ---- WriterNext ----
        for h in 0..self.num_hosts {
            for b in 1..=self.num_cells {
                let s_opt = state.ses(h, b);

                // Claim / ClaimRead
                if state.takes < self.max_takes && self.claimable(state, h, b, state.head(b)) {
                    if self.can.slow_claim {
                        actions.push(Action::ClaimRead { h, b });
                    } else {
                        actions.push(Action::Claim { h, b });
                    }
                }

                // MakeLocal
                if self.can.make_local
                    && state.takes < self.max_takes
                    && b != self.root
                    && state.head(b).is_none()
                    && !state.is_gone(b)
                    && !state.host.makers.iter().any(|&(cell, _)| cell == b)
                    && (0..self.num_hosts).all(|h2| {
                        state.ses(h2, b).is_none()
                            && state.host.proc.get(&h2).is_none_or(|p| p.b != b)
                    })
                    && !state.host.makings.iter().any(|&(_, mk)| mk.b == b)
                {
                    actions.push(Action::MakeLocal { h, b });
                }

                // ResumeMaking
                if s_opt.is_none()
                    && state.host.makings.iter().any(|&(mh, mk)| mh == h && mk.b == b)
                {
                    actions.push(Action::ResumeMaking { h, b });
                }

                if let Some(s) = s_opt {
                    // CheckpointLand (runs regardless of pc, even Stopped)
                    if let Some(cp) = s.ckpt_put
                        && !cp.landed
                    {
                        actions.push(Action::CheckpointLand { h, b });
                    }

                    match s.pc {
                        SessionPc::Claiming => {
                            let will_claim = state.head(b) == Some(&s.rec)
                                || (!self.rules.swaps_in_place && state.head(b).is_none());
                            if !will_claim || state.takes < self.max_takes {
                                actions.push(Action::ClaimWrite { h, b });
                            }
                        }
                        SessionPc::Walk => {
                            actions.push(Action::Freeze { h, b });
                        }
                        SessionPc::Read => {
                            actions.push(Action::RecoverRead { h, b });
                        }
                        SessionPc::State => {
                            actions.push(Action::OpenState { h, b });
                        }
                        SessionPc::Opening => {
                            if s.sput.is_some_and(|p| p.landed) {
                                actions.push(Action::OpenGet { h, b });
                            }
                        }
                        SessionPc::Ready => {
                            // CreateRecord
                            if s.unmade {
                                actions.push(Action::CreateRecord { h, b });
                            }
                            // LazyState
                            if s.lazy && s.sput.is_none() && s.sn == 0 {
                                actions.push(Action::LazyState { h, b });
                            }
                            // Mint
                            if self.can.mint && state.mints < self.max_mints {
                                actions.push(Action::Mint { h, b });
                            }
                            // Commit
                            if state.next_tag <= self.max_commits {
                                let v = self.view(state, h, b);
                                let ws = state.wal_of(h, b);
                                let can_span_on = self.can.span_on
                                    && !ws.is_empty()
                                    && (s.up & bit(ws.last().unwrap().s)) == 0
                                    && ws.last().unwrap().o.cont.is_none();
                                if s.seq < self.segs {
                                    if self.can.commit {
                                        actions.push(Action::Commit { h, b, op: CommitOp::Plain });
                                    }
                                    if self.can.version && s.open.is_empty() {
                                        actions.push(Action::Commit {
                                            h,
                                            b,
                                            op: CommitOp::Version,
                                        });
                                    }
                                    if self.can.seg {
                                        for &x in &s.open {
                                            actions.push(Action::Commit {
                                                h,
                                                b,
                                                op: CommitOp::Seg(x),
                                            });
                                        }
                                    }
                                    if self.can.relocate {
                                        for &(x, loc) in s.st.ext.as_slice() {
                                            if matches!(loc, Loc::Seg { cell, .. } if cell == b)
                                                && v.ext.get(x) == Some(loc)
                                            {
                                                actions.push(Action::Commit {
                                                    h,
                                                    b,
                                                    op: CommitOp::Relocate(x),
                                                });
                                            }
                                        }
                                    }
                                    if self.can.own {
                                        for &x in &s.open {
                                            actions.push(Action::Commit {
                                                h,
                                                b,
                                                op: CommitOp::Own(x),
                                            });
                                        }
                                    }
                                    if self.can.free {
                                        for &(x, _) in v.ext.as_slice() {
                                            actions.push(Action::Commit {
                                                h,
                                                b,
                                                op: CommitOp::Free(x),
                                            });
                                        }
                                    }
                                }
                                if self.can.span && !s.open.is_empty() {
                                    for &x in &s.open {
                                        if s.seq + 1 < self.segs {
                                            actions.push(Action::Commit {
                                                h,
                                                b,
                                                op: CommitOp::Span1 { x, on: false },
                                            });
                                        }
                                        if can_span_on && s.seq < self.segs {
                                            actions.push(Action::Commit {
                                                h,
                                                b,
                                                op: CommitOp::Span1 { x, on: true },
                                            });
                                        }
                                        for &y in &s.open {
                                            if x != y {
                                                if s.seq + 2 < self.segs {
                                                    actions.push(Action::Commit {
                                                        h,
                                                        b,
                                                        op: CommitOp::Span2 { x, y, on: false },
                                                    });
                                                }
                                                if can_span_on && s.seq + 1 < self.segs {
                                                    actions.push(Action::Commit {
                                                        h,
                                                        b,
                                                        op: CommitOp::Span2 { x, y, on: true },
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            // Upload
                            let ws = state.wal_of(h, b);
                            let has_unup = ws.iter().any(|w| (s.up & bit(w.s)) == 0);
                            if has_unup
                                && (!self.rules.record_before_upload
                                    || (!s.unmade
                                        && state.head(b).is_some_and(|r| {
                                            matches!(r.kind, RecordKind::Root | RecordKind::Fork)
                                        })))
                            {
                                actions.push(Action::Upload { h, b });
                            }
                            // AckGet / AckApply / AckNow
                            if let Some(g) = s.get {
                                actions.push(Action::AckApply { h, b, recorded: true });
                                if g.ok && self.can.unrecorded {
                                    actions.push(Action::AckApply { h, b, recorded: false });
                                }
                            } else if self.ack_prefix(state, h, b) > 0 && self.may_ack(s) {
                                if self.can.ack_split {
                                    actions.push(Action::AckGet { h, b });
                                } else {
                                    let ok = self.counts(state, s, b);
                                    actions.push(Action::AckNow { h, b, recorded: true });
                                    if ok && self.can.unrecorded {
                                        actions.push(Action::AckNow { h, b, recorded: false });
                                    }
                                }
                            }
                            // Checkpoint
                            if self.can.checkpoint
                                && s.st.through >= 0
                                && s.st.through > s.ckpt_through
                                && s.ckpt_put.is_none()
                            {
                                actions.push(Action::Checkpoint { h, b });
                            }
                            // WriteState
                            let named = s.ckpt_put.is_some_and(|cp| cp.landed);
                            if s.sput.is_none()
                                && s.sn <= self.segs
                                && !s.lazy
                                && (s.dirty || named || self.can.state)
                            {
                                actions.push(Action::WriteState { h, b });
                            }
                            // StateCount
                            if s.sput.is_some_and(|p| p.landed) {
                                actions.push(Action::StateCount { h, b });
                            }
                            // DropVersion
                            if self.can.drop_version {
                                let mut cands: SmallVec<[VerEntry; 4]> = s.vers.clone();
                                for w in ws {
                                    if let Some(ver) = w.o.ver
                                        && (s.dropped & commit_bit(ver)) == 0
                                    {
                                        insert_ver(&mut cands, VerEntry { id: ver, at: w.s });
                                    }
                                }
                                for v in cands {
                                    actions.push(Action::DropVersion { h, b, v });
                                }
                            }
                            // WriterPreList / WriterCleanPlan
                            if self.can.writer_clean {
                                if !self.rules.writer_lists_after
                                    && state.host.clean_pre.get(&(h, b)).is_none()
                                {
                                    actions.push(Action::WriterPreList { h, b });
                                }
                                if state.clean_pend.is_none()
                                    && !s.lazy
                                    && ((!self.rules.writer_counts && s.sput.is_some())
                                        || (s.sput.is_none() && s.sn > 0))
                                {
                                    actions.push(Action::WriterCleanPlan { h, b });
                                }
                            }
                        }
                        SessionPc::Stopped => {}
                    }
                }
            }
        }

        // StateLand
        for idx in 0..state.host.sinflight.len() {
            actions.push(Action::StateLand(idx as u16));
        }

        // ---- HostNext ----
        for h in 0..self.num_hosts {
            // Crash
            if self.can.crash && state.crashes < self.max_crashes {
                if self.can.disk {
                    actions.push(Action::Crash { h, lose: true, cuts: [0; MAX_CELLS] });
                }
                let c0 = self.cuts(state, h, 1);
                if self.num_cells == 1 {
                    for &k0 in &c0 {
                        actions.push(Action::Crash { h, lose: false, cuts: [k0, 0, 0] });
                    }
                } else if self.num_cells == 2 {
                    let c1 = self.cuts(state, h, 2);
                    for &k0 in &c0 {
                        for &k1 in &c1 {
                            actions.push(Action::Crash { h, lose: false, cuts: [k0, k1, 0] });
                        }
                    }
                } else {
                    let c1 = self.cuts(state, h, 2);
                    let c2 = self.cuts(state, h, 3);
                    for &k0 in &c0 {
                        for &k1 in &c1 {
                            for &k2 in &c2 {
                                actions.push(Action::Crash { h, lose: false, cuts: [k0, k1, k2] });
                            }
                        }
                    }
                }
            }

            // ProcStep
            if let Some(q) = state.host.proc.get(&h) {
                let enabled = if q.op == ProcOp::Restore && q.pc == ProcPc::Check {
                    !self.rules.forks_check
                        || self.version_decided(state, q.v.expect("restore has ver"))
                } else {
                    true
                };
                if enabled {
                    actions.push(Action::ProcStep(h));
                }
            }

            // Place & StartDelete
            for b in 1..=self.num_cells {
                if self.can.place && state.places < self.max_places && state.head(b).is_some() {
                    actions.push(Action::Place { h, b });
                }
                if state.host.proc.get(&h).is_none()
                    && state.head(b).is_some_and(|r| !self.deleted(r))
                    && (self.can.delete || (self.can.delete_root && b == self.root))
                {
                    actions.push(Action::StartDelete { h, b });
                }
            }

            // StartRestore
            if self.can.restore && state.host.proc.get(&h).is_none() {
                for p in 1..=self.num_cells {
                    if !self.trusted(state, p) {
                        continue;
                    }
                    let rvers = self.reader_vers(state, p);
                    if rvers.is_empty() {
                        continue;
                    }
                    for c in 1..=self.num_cells {
                        if c == self.root
                            || c == p
                            || state.head(c).is_some()
                            || state.is_gone(c)
                            || (0..self.num_hosts).any(|h2| state.ses(h2, c).is_some())
                        {
                            continue;
                        }
                        for &v in &rvers {
                            if self.can.local_fork
                                && (state.takes >= self.max_takes
                                    || !self.state_at(state, p, v.at).ok)
                            {
                                continue;
                            }
                            actions.push(Action::StartRestore { h, c, p, v });
                        }
                    }
                }
            }
        }

        // Land
        for idx in 0..state.host.inflight.len() {
            actions.push(Action::Land(idx as u16));
        }

        // ---- GcNext ----
        if self.can.collect
            && state.passes < self.max_passes
            && (self.can.overlap || state.host.gc.iter().all(|g| g.pc == GcPc::Idle))
        {
            for c in 1..=self.num_cells {
                actions.push(Action::GcStart(c));
            }
        }
        for (i, g) in state.host.gc.iter().enumerate() {
            let idx = i as u8;
            match g.pc {
                GcPc::Idle => {}
                GcPc::List => actions.push(Action::GcList(idx)),
                GcPc::Recover => actions.push(Action::GcRecover(idx)),
                GcPc::Relist => actions.push(Action::GcRelist(idx)),
                GcPc::Finish => actions.push(Action::GcFinish(idx)),
            }
        }

        // ---- WriterCleanNext (apply) ----
        if self.can.writer_clean && state.clean_pend.is_some() {
            actions.push(Action::WriterCleanApply);
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        if let Action::WriterCleanPlan { h, b } = action {
            let (pend, used_pre) = self.writer_clean_plan(last, h, b)?;
            let mut next = last.clone();
            next.clean_pend = Some(Box::new(pend));
            if used_pre {
                next.host.clean_pre.remove(&(h, b));
            }
            return Some(next);
        }
        let mut next = last.clone();
        match action {
            Action::Claim { h, b } => {
                let rec = last.head_copy(b).expect("Claim requires head[b]");
                self.claim_as(last, &mut next, h, b, rec);
            }
            Action::ClaimRead { h, b } => {
                let rec = last.head_copy(b).expect("ClaimRead requires head[b]");
                next.set_ses(h, b, Session::claiming(rec));
            }
            Action::ClaimWrite { h, b } => {
                let s = last.ses(h, b).expect("ClaimWrite requires session");
                if last.head(b) == Some(&s.rec)
                    || (!self.rules.swaps_in_place && last.head(b).is_none())
                {
                    self.claim_as(last, &mut next, h, b, s.rec);
                } else {
                    next.stop_ses(h, b);
                }
            }
            Action::MakeLocal { h, b: c } => {
                let g = last.gen_id + 1;
                let tk = last.host.tok[h as usize][(c - 1) as usize];
                let maker = Maker::Made { cell: c, host: h };
                let mut r = Record::new(RecordKind::Root, None, maker, 0);
                r.epoch = 1;
                r.token = tk;
                r.holder = g;
                r.opened = 1;
                let ses = self.local_session(last, h, c, None, CellState::FRESH, g, r, true);
                next.set_ses(h, c, ses);
                if self.rules.makings_kept {
                    next.host.makings.insert((h, Making { b: c, rec: r }));
                }
                next.host.makers.insert((c, maker));
                let tk_i8 = tk as i8;
                if tk_i8 > next.taken[(c - 1) as usize] {
                    next.taken[(c - 1) as usize] = tk_i8;
                }
                next.seen |= SEEN_LOCAL_MADE;
                next.gen_id = g;
                next.takes = last.takes + 1;
            }
            Action::CreateRecord { h, b } => {
                let s = last.ses(h, b).expect("CreateRecord requires session");
                if last.head(b).is_none() && !last.is_gone(b) {
                    next.set_head(b, Some(s.rec));
                    let mut s2 = s.clone();
                    s2.unmade = false;
                    next.set_ses(h, b, s2);
                } else {
                    next.stop_ses(h, b);
                }
                next.host.makings.retain(|&(mh, mk)| !(mh == h && mk.b == b));
            }
            Action::ResumeMaking { h, b } => {
                let mk = last
                    .host
                    .makings
                    .iter()
                    .copied()
                    .find(|&(mh, mk)| mh == h && mk.b == b)
                    .expect("ResumeMaking requires making");
                if last.head(b).is_none() && !last.is_gone(b) {
                    next.set_head(b, Some(mk.1.rec));
                }
                next.host.makings.remove(&mk);
                next.seen |= SEEN_MAKING_RESUMED;
            }
            Action::Freeze { h, b } => {
                let s = last.ses(h, b).expect("Freeze requires session");
                let f = s.from;
                let sts = last.states_for_cell(b);
                let st = newest_in(&sts, f);
                let rn = match st {
                    None => s.rec.runs,
                    Some(x) => x.runs,
                };
                let base = match st {
                    None => rn.len,
                    Some(x) => x.end,
                };
                let end = self.walk_end(last, b, f, base);
                let dropped = match st {
                    None => 0,
                    Some(x) => x.dropped,
                };
                let mut vers: SmallVec<[VerEntry; 4]> = SmallVec::new();
                if self.rules.versions_carried {
                    if let Some(x) = st {
                        for &v in &x.vers {
                            if (dropped & commit_bit(v.id)) == 0 {
                                insert_ver(&mut vers, v);
                            }
                        }
                    }
                    for q in base..end {
                        if self.seg_at(last, b, q, f)
                            && let Some(ver) =
                                self.seg_obj(last, b, q, self.ke(f)).and_then(|o| o.ver)
                            && (dropped & commit_bit(ver)) == 0
                        {
                            insert_ver(&mut vers, VerEntry { id: ver, at: q });
                        }
                    }
                }
                let mut chain = rn;
                while chain.len < end {
                    chain.push(f);
                }
                let mut s2 = s.clone();
                s2.end = end;
                s2.runs = chain;
                s2.chain = chain;
                s2.hckpt = st.and_then(|x| x.ckpt);
                s2.vers = vers;
                s2.dropped = dropped;
                let started = self.started(last, s2, b);
                next.set_ses(h, b, started);
                if (end..self.segs).any(|q| self.seg_at(last, b, q, f)) {
                    next.seen |= SEEN_PAST_END_WALKED;
                }
            }
            Action::RecoverRead { h, b } => {
                let s = last.ses(h, b).expect("RecoverRead requires session");
                let r = self.follow_chain(last, b, s.st, s.at, s.end, &s.chain, SortedSet::new());
                if !r.ok {
                    next.stop_ses(h, b);
                } else {
                    let mut s1 = s.clone();
                    s1.st = r.st;
                    s1.seq = s.end;
                    if s.from == 0 {
                        self.opened(last, &mut next, h, b, s1);
                    } else if self.can.open_lazy
                        && (last.wal_of(h, b).is_empty() || !self.rules.wal_acks_after_state)
                    {
                        s1.lazy = true;
                        self.opened(last, &mut next, h, b, s1);
                    } else {
                        s1.pc = SessionPc::State;
                        next.set_ses(h, b, s1);
                    }
                }
            }
            Action::OpenState { h, b } => {
                let s = last.ses(h, b).expect("OpenState requires session");
                let o = self.state_of(s, s.hckpt);
                let late = self.can.late_states;
                if late {
                    next.host.sinflight.insert(InflightState { h, b, g: s.gen_id, o });
                } else {
                    let wk = WrittenKey::State { cell: b, epoch: o.e, n: o.n };
                    next.record_write(wk, WrittenObj::State(o.clone()));
                    next.states.insert((b, o));
                }
                let mut s2 = s.clone();
                s2.pc = SessionPc::Opening;
                s2.sn = 1;
                s2.sput = Some(StatePut { n: 0, landed: !late, drops: 0 });
                next.set_ses(h, b, s2);
            }
            Action::OpenGet { h, b } => {
                let s = last.ses(h, b).expect("OpenGet requires session");
                if !last.taking(s, b) {
                    next.stop_ses(h, b);
                    next.seen |= SEEN_OPEN_REFUSED;
                } else {
                    if self.can.open_lazy {
                        let anc = self.anc_mask(last, s.st.tip);
                        if last
                            .wal_of(h, b)
                            .iter()
                            .any(|w| (anc & commit_bit(seg_commit(&w.o))) != 0)
                        {
                            next.seen |= SEEN_EAGER_RETURN;
                        }
                    }
                    let mut s2 = s.clone();
                    s2.sput = None;
                    self.opened(last, &mut next, h, b, s2);
                }
            }
            Action::LazyState { h, b } => {
                let s = last.ses(h, b).expect("LazyState requires session");
                let o = self.state_of(s, s.hckpt);
                let late = self.can.late_states;
                if late {
                    next.host.sinflight.insert(InflightState { h, b, g: s.gen_id, o });
                } else {
                    let wk = WrittenKey::State { cell: b, epoch: o.e, n: o.n };
                    next.record_write(wk, WrittenObj::State(o.clone()));
                    next.states.insert((b, o));
                }
                let mut s2 = s.clone();
                s2.sn = 1;
                s2.pdrops = 0;
                s2.dirty = false;
                s2.sput = Some(StatePut { n: 0, landed: !late, drops: s.pdrops });
                next.set_ses(h, b, s2);
            }
            Action::Mint { h, b } => {
                let s = last.ses(h, b).expect("Mint requires session");
                let x = ExtId { cell: b, epoch: s.next.0, seq: s.next.1 };
                if last.minted.contains(&x) {
                    next.twice = true;
                }
                next.minted.insert(x);
                let mut s2 = s.clone();
                insert_ext(&mut s2.open, x);
                s2.next.1 += 1;
                next.set_ses(h, b, s2);
                next.mints = last.mints + 1;
            }
            Action::Commit { h, b, op } => {
                let s = last.ses(h, b).expect("Commit requires session");
                let t = last.next_tag;
                let ws = last.wal_of(h, b);
                let view = self.view(last, h, b);
                let mut xs: SmallVec<[ExtId; 2]> = SmallVec::new();
                let mut on = false;
                let mut single_x: Option<ExtId> = None;
                match op {
                    CommitOp::Plain | CommitOp::Version => {}
                    CommitOp::Seg(x)
                    | CommitOp::Relocate(x)
                    | CommitOp::Own(x)
                    | CommitOp::Free(x) => {
                        single_x = Some(x);
                    }
                    CommitOp::Span1 { x, on: o_flag } => {
                        xs.push(x);
                        on = o_flag;
                    }
                    CommitOp::Span2 { x, y, on: o_flag } => {
                        xs.push(x);
                        xs.push(y);
                        on = o_flag;
                    }
                }
                let on_u8 = u8::from(on);
                let n = xs.len() as u8 - on_u8;
                let mut new_wal: Vec<WalEntry> = ws.to_vec();
                if on {
                    new_wal.last_mut().expect("spanOn requires non-empty wal").o.cont =
                        Some(Cont { commit: t, ext: xs[0] });
                }
                for i in 1..=n {
                    new_wal.push(WalEntry {
                        s: s.seq + i - 1,
                        o: SegObj {
                            epoch: s.epoch,
                            commit: 0,
                            ext: None,
                            own: None,
                            free: None,
                            next: s.next,
                            ver: None,
                            cont: Some(Cont { commit: t, ext: xs[(i + on_u8 - 1) as usize] }),
                        },
                    });
                }
                let final_o = SegObj {
                    epoch: s.epoch,
                    commit: t,
                    ext: match op {
                        CommitOp::Seg(x) | CommitOp::Relocate(x) => Some(x),
                        _ => None,
                    },
                    own: match op {
                        CommitOp::Own(x) => Some(x),
                        _ => None,
                    },
                    free: match op {
                        CommitOp::Free(x) => Some(x),
                        _ => None,
                    },
                    next: s.next,
                    ver: if op == CommitOp::Version { Some(t) } else { None },
                    cont: None,
                };
                new_wal.push(WalEntry { s: s.seq + n, o: final_o });
                next.set_wal(h, b, new_wal);

                let mut s2 = s.clone();
                s2.seq = s.seq + n + 1;
                if let Some(x) = single_x {
                    remove_ext(&mut s2.open, &x);
                }
                for &x in &xs {
                    remove_ext(&mut s2.open, &x);
                }
                if op == CommitOp::Version && !self.rules.versions_acked {
                    insert_ver(&mut s2.vers, VerEntry { id: t, at: s.seq + n });
                    s2.dirty = true;
                }
                next.set_ses(h, b, s2);

                let mut seals: SmallVec<[ExtId; 2]> = SmallVec::new();
                match op {
                    CommitOp::Seg(x) | CommitOp::Own(x) | CommitOp::Relocate(x) => {
                        insert_ext(&mut seals, x);
                    }
                    CommitOp::Span1 { .. } | CommitOp::Span2 { .. } => {
                        for &x in &xs {
                            insert_ext(&mut seals, x);
                        }
                    }
                    CommitOp::Plain | CommitOp::Version | CommitOp::Free(_) => {}
                }
                next.push_commit(CommitInfo {
                    cell: b,
                    parent: view.tip,
                    seals,
                    free: final_o.free,
                    ver: op == CommitOp::Version,
                    asked: false,
                    dropped: false,
                });
                if let CommitOp::Relocate(x) = op
                    && let Some(Loc::Seg { cell, seg, ke }) = s.st.ext.get(x)
                {
                    next.relocated.insert(ObjKey::Seg { cell, seg, ke });
                }
                next.next_tag = t + 1;
            }
            Action::Upload { h, b } => {
                let s = last.ses(h, b).expect("Upload requires session");
                let w = last
                    .wal_of(h, b)
                    .iter()
                    .find(|w| (s.up & bit(w.s)) == 0)
                    .expect("Upload requires unuploaded segment");
                if let Some(x) = w.o.own {
                    next.own.insert(OwnExt { b, e: w.o.epoch, s: w.s, x });
                }
                next.host.inflight.insert(InflightSeg { h, b, g: s.gen_id, s: w.s, o: w.o });
                let mut s2 = s.clone();
                s2.up |= bit(w.s);
                next.set_ses(h, b, s2);
                if s.lazy && s.sput.is_none() {
                    next.seen |= SEEN_UPLOAD_BEFORE_STATE;
                }
            }
            Action::Land(idx) => {
                let m = last.host.inflight.as_slice()[idx as usize];
                let ke = self.ke(m.o.epoch);
                next.host.inflight.remove(&m);
                next.seg.insert((m.b, m.s, ke), m.o);
                next.record_write(
                    WrittenKey::Seg { cell: m.b, seg: m.s, ke },
                    WrittenObj::Seg(m.o),
                );
                if let Some(s) = last.ses(m.h, m.b)
                    && s.gen_id == m.g
                    && s.pc != SessionPc::Stopped
                {
                    let mut s2 = s.clone();
                    s2.done |= bit(m.s);
                    next.set_ses(m.h, m.b, s2);
                }
            }
            Action::AckGet { h, b } => {
                let s = last.ses(h, b).expect("AckGet requires session");
                let mut s2 = s.clone();
                s2.get = Some(AckGetState {
                    n: self.ack_prefix(last, h, b),
                    ok: self.counts(last, s, b),
                    first: self.counts_first(s),
                });
                next.set_ses(h, b, s2);
            }
            Action::AckApply { h, b, recorded } => {
                let g = last.ses(h, b).and_then(|s| s.get).expect("AckApply requires pending get");
                self.ack_apply_with(last, &mut next, h, b, g, recorded);
            }
            Action::AckNow { h, b, recorded } => {
                let s = last.ses(h, b).expect("AckNow requires session");
                let g = AckGetState {
                    n: self.ack_prefix(last, h, b),
                    ok: self.counts(last, s, b),
                    first: self.counts_first(s),
                };
                self.ack_apply_with(last, &mut next, h, b, g, recorded);
            }
            Action::DropVersion { h, b, v } => {
                let s = last.ses(h, b).expect("DropVersion requires session");
                let ws = last.wal_of(h, b);
                let is_pending = ws.iter().any(|w| {
                    w.o.ver == Some(v.id) && w.s == v.at && (s.dropped & commit_bit(v.id)) == 0
                });
                let mut s2 = s.clone();
                remove_ver(&mut s2.vers, &v);
                s2.dropped |= commit_bit(v.id);
                s2.pdrops |= commit_bit(v.id);
                s2.dirty = true;
                next.set_ses(h, b, s2);
                next.commits[(v.id - 1) as usize].asked = true;
                if is_pending {
                    next.seen |= SEEN_DROPPED_PAST_END;
                }
            }
            Action::Checkpoint { h, b } => {
                let s = last.ses(h, b).expect("Checkpoint requires session");
                let q = s.st.through;
                let mut s2 = s.clone();
                s2.ckpt_through = q;
                s2.ckpt_put = Some(CkptPut { q: q as u8, st: s.st, landed: false });
                next.set_ses(h, b, s2);
            }
            Action::CheckpointLand { h, b } => {
                let s = last.ses(h, b).expect("CheckpointLand requires session");
                let cp = s.ckpt_put.expect("CheckpointLand requires ckpt_put");
                let ke = self.ke(s.epoch);
                next.ckpt.insert((b, cp.q, ke), cp.st);
                next.record_write(
                    WrittenKey::Ckpt { cell: b, seg: cp.q, ke },
                    WrittenObj::Ckpt(cp.st),
                );
                let mut s2 = s.clone();
                s2.ckpt_put = Some(CkptPut { landed: true, ..cp });
                next.set_ses(h, b, s2);
            }
            Action::WriteState { h, b } => {
                let s = last.ses(h, b).expect("WriteState requires session");
                let named = s.ckpt_put.is_some_and(|cp| cp.landed);
                let ck = if named {
                    Some((s.ckpt_put.expect("named implies ckpt_put").q, s.epoch))
                } else {
                    s.hckpt
                };
                let o = self.state_of(s, ck);
                let mut s2 = s.clone();
                s2.sn = s.sn + 1;
                s2.hckpt = ck;
                s2.dirty = false;
                s2.pdrops = 0;
                if named {
                    s2.ckpt_put = None;
                }
                if self.can.late_states {
                    next.host.sinflight.insert(InflightState { h, b, g: s.gen_id, o });
                    s2.sput = Some(StatePut { n: s.sn, landed: false, drops: s.pdrops });
                    next.set_ses(h, b, s2);
                } else {
                    let wk = WrittenKey::State { cell: b, epoch: o.e, n: o.n };
                    next.record_write(wk, WrittenObj::State(o.clone()));
                    next.states.insert((b, o));
                    if self.counts(last, s, b) {
                        next.set_ses(h, b, s2);
                        for t in 1..next.next_tag {
                            if (s.pdrops & commit_bit(t)) != 0 {
                                next.commits[(t - 1) as usize].dropped = true;
                            }
                        }
                    } else {
                        next.stop_ses(h, b);
                    }
                }
            }
            Action::StateLand(idx) => {
                let m = last.host.sinflight.as_slice()[idx as usize].clone();
                next.host.sinflight.remove(&m);
                let wk = WrittenKey::State { cell: m.b, epoch: m.o.e, n: m.o.n };
                next.record_write(wk, WrittenObj::State(m.o.clone()));
                next.states.insert((m.b, m.o.clone()));
                if let Some(s) = last.ses(m.h, m.b)
                    && s.gen_id == m.g
                    && s.pc != SessionPc::Stopped
                    && let Some(p) = s.sput
                    && p.n == m.o.n
                {
                    let mut s2 = s.clone();
                    s2.sput = Some(StatePut { landed: true, ..p });
                    next.set_ses(m.h, m.b, s2);
                }
                if last.head(m.b).is_some_and(|r| m.o.e < r.epoch) {
                    next.seen |= SEEN_LATE_STATE;
                    if m.o.n == 0 && self.can.open_lazy {
                        next.seen |= SEEN_LAZY_LATE_STATE;
                    }
                }
            }
            Action::StateCount { h, b } => {
                let s = last.ses(h, b).expect("StateCount requires session");
                if !self.counts(last, s, b) {
                    next.stop_ses(h, b);
                    if self.can.writer_seen {
                        next.seen |= SEEN_WRITER_COUNT_REFUSED;
                    }
                } else {
                    let drops = s.sput.expect("StateCount requires sput").drops;
                    let mut s2 = s.clone();
                    s2.sput = None;
                    s2.lazy = false;
                    next.set_ses(h, b, s2);
                    for t in 1..next.next_tag {
                        if (drops & commit_bit(t)) != 0 {
                            next.commits[(t - 1) as usize].dropped = true;
                        }
                    }
                }
            }
            Action::Crash { h, lose, cuts } => {
                for b in 1..=self.num_cells {
                    if lose {
                        next.set_wal(h, b, Vec::new());
                    } else {
                        let k = cuts[(b - 1) as usize] as usize;
                        let ws = last.wal_of(h, b);
                        next.set_wal(h, b, ws[..k].to_vec());
                    }
                    next.host.ses.remove(&(h, b));
                }
                if lose {
                    next.host.makings.retain(|&(mh, _)| mh != h);
                }
                if let Some(&q) = last.host.proc.get(&h) {
                    if lose || !self.rules.makings_kept || !q.is_local_making() {
                        next.host.proc.remove(&h);
                    } else if q.op == ProcOp::Restore {
                        let mut q2 = q;
                        q2.pc = ProcPc::Record;
                        next.host.proc.insert(h, q2);
                    }
                }
                next.crashes = last.crashes + 1;
            }
            Action::Place { h, b } => {
                let new_tok = last.placed[(b - 1) as usize] + 1;
                next.host.tok[h as usize][(b - 1) as usize] = new_tok;
                next.placed[(b - 1) as usize] = new_tok;
                next.places = last.places + 1;
            }
            Action::StartDelete { h, b } => {
                let tk = last.host.tok[h as usize][(b - 1) as usize];
                next.host.proc.insert(
                    h,
                    Proc {
                        op: ProcOp::Delete,
                        b,
                        pc: ProcPc::End,
                        o: Maker::None,
                        tk,
                        og: None,
                        bs: 0,
                        v: None,
                        lg: 0,
                    },
                );
                if (tk as i8) >= last.taken[(b - 1) as usize] {
                    let maker = last.head(b).expect("StartDelete requires head").maker;
                    next.host.doomed.insert(maker);
                }
            }
            Action::StartRestore { h, c, p, v } => {
                let local = self.can.local_fork;
                let lg = if local { last.gen_id + 1 } else { 0 };
                let tk = last.host.tok[h as usize][(c - 1) as usize];
                let q = Proc {
                    op: ProcOp::Restore,
                    b: c,
                    pc: ProcPc::Check,
                    o: Maker::Restore { cell: c, host: h },
                    tk,
                    og: Some((p, v.at)),
                    bs: v.id,
                    v: Some((p, v.id)),
                    lg,
                };
                let refers = self.rules.forks_refer_first && self.rules.references;
                let first = refers && !self.rules.forks_record_first;
                let fk_rec = self.forking_record(&q);
                if first {
                    next.refs.insert(Ref { p, at: v.at, c });
                    let mut q2 = q;
                    q2.pc = ProcPc::Fork;
                    next.host.proc.insert(h, q2);
                } else if q.lg > 0 {
                    let mut q2 = q;
                    q2.pc = ProcPc::Record;
                    next.host.proc.insert(h, q2);
                } else {
                    next.set_head(c, Some(fk_rec));
                    let mut q2 = q;
                    q2.pc = if refers { ProcPc::Refer } else { ProcPc::Check };
                    next.host.proc.insert(h, q2);
                }
                if q.lg > 0 {
                    let st = CellState::inherit(&self.state_at(last, p, v.at).st);
                    let ses = self.local_session(last, h, c, q.og, st, q.lg, fk_rec, false);
                    next.set_ses(h, c, ses);
                    next.gen_id = last.gen_id + 1;
                    next.takes = last.takes + 1;
                    let tk_i8 = q.tk as i8;
                    if tk_i8 > next.taken[(c - 1) as usize] {
                        next.taken[(c - 1) as usize] = tk_i8;
                    }
                    next.seen |= SEEN_LOCAL_FORK;
                }
            }
            Action::ProcStep(h) => {
                let q = *last.host.proc.get(&h).expect("ProcStep requires proc");
                let b = q.b;
                let failed = q.op == ProcOp::Restore
                    && q.pc == ProcPc::Check
                    && self.rules.forks_check
                    && self.version_gone(last, q.v.expect("restore has ver"));
                match (q.op, q.pc) {
                    (ProcOp::Delete, ProcPc::End) => {
                        let fenced = last.head(b).is_some_and(|r| {
                            !self.deleted(r) && self.rules.delete_tokens && r.token > q.tk
                        });
                        if !fenced {
                            self.ended(&mut next, h, b);
                        }
                        next.host.proc.remove(&h);
                    }
                    (ProcOp::Restore, ProcPc::Record) => {
                        let next_pc = if self.rules.forks_refer_first && self.rules.references {
                            ProcPc::Refer
                        } else {
                            ProcPc::Check
                        };
                        if last.head(b).is_none() && !last.is_gone(b) {
                            next.set_head(b, Some(self.forking_record(&q)));
                            let mut q2 = q;
                            q2.pc = next_pc;
                            next.host.proc.insert(h, q2);
                        } else if last.head(b).is_some_and(|r| {
                            !self.deleted(r) && r.holder == q.lg && r.kind == RecordKind::Forking
                        }) {
                            let mut q2 = q;
                            q2.pc = next_pc;
                            next.host.proc.insert(h, q2);
                        } else {
                            next.host.proc.remove(&h);
                        }
                    }
                    (ProcOp::Restore, ProcPc::Refer) => {
                        if self.rules.references {
                            let (op, oat) = q.og.expect("restore has origin");
                            next.refs.insert(Ref { p: op, at: oat, c: b });
                        }
                        let mut q2 = q;
                        q2.pc = ProcPc::Check;
                        next.host.proc.insert(h, q2);
                    }
                    (ProcOp::Restore, ProcPc::Fork) => {
                        if last.head(b).is_none() {
                            next.set_head(b, Some(self.forking_record(&q)));
                            let mut q2 = q;
                            q2.pc = ProcPc::Check;
                            next.host.proc.insert(h, q2);
                        } else {
                            next.host.proc.remove(&h);
                        }
                    }
                    (ProcOp::Restore, ProcPc::Check) => {
                        let mut q2 = q;
                        if failed {
                            q2.op = ProcOp::Delete;
                            q2.pc = ProcPc::End;
                        } else {
                            q2.pc = ProcPc::Make;
                        }
                        next.host.proc.insert(h, q2);
                    }
                    (ProcOp::Restore, ProcPc::Make) => {
                        if let Some(mut r) = last.head_copy(b)
                            && !self.deleted(&r)
                        {
                            if r.kind == RecordKind::Forking {
                                r.kind = RecordKind::Fork;
                            }
                            next.set_head(b, Some(r));
                            next.host.makers.insert((b, q.o));
                            if !self.rules.forks_refer_first && self.rules.references {
                                let (op, oat) = q.og.expect("restore has origin");
                                next.refs.insert(Ref { p: op, at: oat, c: b });
                            }
                        }
                        next.host.proc.remove(&h);
                    }
                    _ => unreachable!("invalid proc (op, pc)"),
                }
                if failed {
                    next.host.doomed.insert(q.o);
                    if q.lg > 0 {
                        next.seen |= SEEN_LOCAL_FORK_FAILED;
                    }
                    if self.can.writer_seen {
                        next.seen |= SEEN_RESTORE_REFUSED;
                    }
                }
            }
            Action::GcStart(c) => {
                let ru = Self::refs_under(last, c);
                let stale = SortedSet::from_vec(
                    ru.iter().copied().filter(|r| last.marked.contains(r)).collect(),
                );
                let pass = GcPass {
                    pc: if self.can.list_split { GcPc::List } else { GcPc::Recover },
                    cell: c,
                    objs: if self.rules.candidates_first {
                        self.listing(last, c)
                    } else {
                        SortedSet::new()
                    },
                    rec: None,
                    rec0: last.head_copy(c),
                    live: None,
                    refs: if self.rules.references_relisted { SortedSet::new() } else { ru },
                    pts: SortedSet::new(),
                    stale,
                    sts: SortedSet::new(),
                    fresh: false,
                };
                next.push_gc(pass);
                if last.head(c).is_none() && (0..self.num_hosts).any(|h| last.ready(h, c)) {
                    next.seen |= SEEN_PASS_OVER_UNMADE;
                }
                next.passes = last.passes + 1;
            }
            Action::GcList(i) => {
                let idx = i as usize;
                let g = &last.host.gc[idx];
                let c = g.cell;
                let changed = last.head_copy(c) != g.rec0;
                if self.rules.reread_after_listing {
                    next.host.gc[idx].sts = SortedSet::from_vec(last.states_for_cell(c));
                    next.host.gc[idx].fresh = !changed;
                    next.host.gc[idx].pc = GcPc::Recover;
                } else if self.rules.collector_reread && changed {
                    next.host.gc[idx] = GcPass::idle_for(c);
                    next.seen |= SEEN_REREAD_CHANGED;
                } else {
                    next.host.gc[idx].pc = GcPc::Recover;
                }
            }
            Action::GcRecover(i) => {
                let idx = i as usize;
                let g = &last.host.gc[idx];
                let c = g.cell;
                let r0 = g.rec0;
                let split = self.can.list_split;
                let sts_owned;
                let sts: &[StateObj] = if split && self.rules.reread_after_listing {
                    g.sts.as_slice()
                } else {
                    sts_owned = last.states_for_cell(c);
                    &sts_owned
                };
                let reread =
                    self.rules.collector_reread && (!split || self.rules.reread_after_listing);
                let changed = last.head_copy(c) != r0;
                let ab = self.rules.collector_abandons
                    && r0.is_some_and(|r| {
                        !self.deleted(&r)
                            && r.kind == RecordKind::Forking
                            && self.version_gone(last, r.ver.expect("forking has ver"))
                    });
                let r1 = if ab {
                    let mut r = r0.expect("ab implies r0");
                    r.epoch = self.final_epoch();
                    Some(r)
                } else {
                    r0
                };
                let live = r1.is_some_and(|r| !self.deleted(&r));
                let mid_take = live && !self.trusted_in(sts, r1.as_ref());
                if (reread && changed) || mid_take {
                    next.host.gc[idx] = GcPass::idle_for(c);
                    if changed {
                        next.seen |= SEEN_REREAD_CHANGED;
                    }
                    if mid_take {
                        next.seen |= SEEN_MID_TAKE_SKIPPED;
                    }
                    if reread && changed && split && g.fresh {
                        next.seen |= SEEN_TAKEN_AFTER_LISTING;
                    }
                } else {
                    if ab && !changed {
                        next.set_head(c, r1);
                    }
                    if live {
                        let r1_val = r1.expect("live implies r1");
                        let raw_v = self.view_in(last, sts, c, &r1_val);
                        if raw_v.end > raw_v.base {
                            next.seen |= SEEN_PAST_STATE_END;
                        }
                        let v = self.collect_in(last, sts, c, &r1_val);
                        let got = self.recover_view(last, c, r1_val.origin, &v);
                        let mut vs: Vec<OriginResult> = Vec::new();
                        if self.rules.versions_kept {
                            for x in &v.vers {
                                vs.push(self.origin_state(last, c, x.at));
                            }
                        }
                        if !got.ok || vs.iter().any(|fp| !fp.ok) {
                            next.errors |= ERR_PASS_LOST_LIVE;
                            next.host.gc[idx] = GcPass::idle_for(c);
                        } else {
                            let pts = SortedSet::from_vec(
                                vs.into_iter()
                                    .map(|fp| KeptState { ext: fp.ext, touched: fp.touched })
                                    .collect(),
                            );
                            next.host.gc[idx].rec = r1;
                            next.host.gc[idx].live = Some(GcLive {
                                ext: got.st.ext,
                                end: v.base,
                                epoch: v.opened,
                                ckpt: got.ckpt,
                                sn: v.st.as_ref().map_or(0, |st| st.n),
                                touched: got.touched,
                            });
                            next.host.gc[idx].pts = pts;
                            next.host.gc[idx].pc = GcPc::Relist;
                        }
                    } else {
                        next.host.gc[idx].rec = r1;
                        next.host.gc[idx].live = None;
                        next.host.gc[idx].pts = SortedSet::new();
                        next.host.gc[idx].pc = GcPc::Relist;
                    }
                }
            }
            Action::GcRelist(i) => {
                let idx = i as usize;
                let g = &last.host.gc[idx];
                let listed = if self.rules.references_relisted {
                    Self::refs_under(last, g.cell)
                } else {
                    g.refs.clone()
                };
                let (pts, lost) = self.ref_origins(last, &listed);
                if lost {
                    next.errors |= ERR_PASS_LOST_LIVE;
                    next.host.gc[idx] = GcPass::idle_for(g.cell);
                } else {
                    next.host.gc[idx].refs = listed;
                    next.host.gc[idx].pts.extend_from_slice(pts.as_slice());
                    next.host.gc[idx].pc = GcPc::Finish;
                }
            }
            Action::GcFinish(i) => {
                let idx = i as usize;
                let g = &last.host.gc[idx];
                let c = g.cell;
                let fenced = ((idx + 1)..last.passes as usize).any(|j| last.host.gc[j].cell == c);
                if !fenced {
                    let r = g.rec;
                    let objs_owned;
                    let objs: &SortedSet<ObjKey> = if self.rules.candidates_first {
                        &g.objs
                    } else {
                        objs_owned = self.listing(last, c);
                        &objs_owned
                    };
                    let mut touched = Vec::new();
                    let mut named = Vec::new();
                    if let Some(l) = &g.live {
                        touched.extend_from_slice(l.touched.as_slice());
                        for &(x, loc) in l.ext.as_slice() {
                            match loc {
                                Loc::Seg { cell, seg, ke } => {
                                    named.push(ObjKey::Seg { cell, seg, ke });
                                }
                                Loc::Own { cell, epoch, seg } => {
                                    named.push(ObjKey::Own { cell, epoch, seg, ext: x });
                                }
                            }
                        }
                    }
                    for p in g.pts.iter() {
                        touched.extend_from_slice(p.touched.as_slice());
                        for &(x, loc) in p.ext.as_slice() {
                            match loc {
                                Loc::Seg { cell, seg, ke } => {
                                    named.push(ObjKey::Seg { cell, seg, ke });
                                }
                                Loc::Own { cell, epoch, seg } => {
                                    named.push(ObjKey::Own { cell, epoch, seg, ext: x });
                                }
                            }
                        }
                    }
                    let touched = SortedSet::from_vec(touched);
                    let named = SortedSet::from_vec(named);
                    let dead = r.is_none_or(|rec| self.deleted(&rec)) && g.refs.is_empty();
                    let removed = dead && !last.marked.iter().any(|m| m.p == c);

                    let ahead = |b: u8, s: u8, e: u8| -> bool {
                        if let Some(l) = &g.live {
                            b == c && self.rules.collector_epochs && e >= l.epoch && s >= l.end
                        } else {
                            false
                        }
                    };
                    let ckpt_ahead = |b: u8, s: u8, e: u8| -> bool {
                        if let Some(l) = &g.live {
                            b == c
                                && self.rules.collector_epochs
                                && e >= l.epoch
                                && l.ckpt.is_none_or(|ck| ck < (s, e))
                        } else {
                            false
                        }
                    };
                    let state_ahead = |b: u8, e: u8, n: u8| -> bool {
                        if let Some(l) = &g.live {
                            b == c
                                && self.rules.collector_epochs
                                && (e > l.epoch || (e == l.epoch && n >= l.sn))
                        } else {
                            false
                        }
                    };

                    let mut doomed = Vec::new();
                    for &k in objs.iter() {
                        let is_doomed = match k {
                            ObjKey::Ckpt { cell, seg, ke } => {
                                !touched.contains(&k) && !ckpt_ahead(cell, seg, ke)
                            }
                            ObjKey::Seg { cell, seg, ke } => {
                                !ahead(cell, seg, ke)
                                    && !touched.contains(&k)
                                    && !named.contains(&k)
                            }
                            ObjKey::Own { cell, epoch, seg, .. } => {
                                !named.contains(&k) && !ahead(cell, seg, epoch)
                            }
                            ObjKey::State { cell, epoch, n } => {
                                !touched.contains(&k) && !state_ahead(cell, epoch, n)
                            }
                            ObjKey::Head { .. } => removed,
                        };
                        if is_doomed {
                            doomed.push(k);
                        }
                    }
                    let doomed = SortedSet::from_vec(doomed);
                    if !doomed.is_empty() {
                        next.seg.retain(|&(b, s, e), _| {
                            !doomed.contains(&ObjKey::Seg { cell: b, seg: s, ke: e })
                        });
                        next.own.retain(|o| {
                            !doomed.contains(&ObjKey::Own {
                                cell: o.b,
                                epoch: o.e,
                                seg: o.s,
                                ext: o.x,
                            })
                        });
                        next.ckpt.retain(|&(b, s, e), _| {
                            !doomed.contains(&ObjKey::Ckpt { cell: b, seg: s, ke: e })
                        });
                        next.states.retain(|(b, st)| {
                            !doomed.contains(&ObjKey::State { cell: *b, epoch: st.e, n: st.n })
                        });
                        for b in 1..=self.num_cells {
                            if doomed.contains(&ObjKey::Head { cell: b }) {
                                next.set_head(b, None);
                                next.gone |= cell_bit(b);
                            }
                        }
                    }
                    let retiring = if let Some(rec) = r
                        && self.deleted(&rec)
                        && let Some((op, oat)) = rec.origin
                        && (!self.rules.references_held || dead)
                    {
                        Some(Ref { p: op, at: oat, c })
                    } else {
                        None
                    };
                    if let Some(ret) = retiring {
                        next.refs.remove(&ret);
                        next.retired.insert(ret);
                        let unmarked = r.is_some_and(|rec| rec.kind == RecordKind::Fork);
                        if self.rules.retirements_marked && !unmarked {
                            next.marked.insert(ret);
                        }
                    }
                    for sref in g.stale.iter() {
                        next.refs.remove(sref);
                    }
                }
                next.host.gc[idx] = GcPass::idle_for(c);
            }
            Action::WriterPreList { h, b } => {
                next.host.clean_pre.insert((h, b), Self::refs_under(last, b));
            }
            Action::WriterCleanPlan { .. } => {
                unreachable!("WriterCleanPlan handled above")
            }
            Action::WriterCleanApply => {
                let w = last.clean_pend.as_deref().expect("WriterCleanApply requires clean_pend");
                let b = w.b;
                let d = &w.d;
                next.seg
                    .retain(|&(c, s, e), _| !d.contains(&ObjKey::Seg { cell: c, seg: s, ke: e }));
                next.own.retain(|o| {
                    !d.contains(&ObjKey::Own { cell: o.b, epoch: o.e, seg: o.s, ext: o.x })
                });
                next.ckpt
                    .retain(|&(c, s, e), _| !d.contains(&ObjKey::Ckpt { cell: c, seg: s, ke: e }));
                next.states.retain(|(c, st)| {
                    !d.contains(&ObjKey::State { cell: *c, epoch: st.e, n: st.n })
                });
                next.clean_pend = None;
                if self.can.writer_seen {
                    let late = last.head(b).is_some_and(|r| r.epoch > w.e);
                    let overlap = last.host.gc.iter().any(|g| g.pc == GcPc::Finish && g.cell == b);
                    let dropped = last.commits.iter().any(|c| c.dropped && c.cell == b);
                    let fork_win = dropped
                        && (1..=self.num_cells).any(|c| {
                            self.live_rec(last, c)
                                && last
                                    .head(c)
                                    .and_then(|r| r.origin)
                                    .is_some_and(|(op, _)| op == b)
                        });
                    let drop_win = dropped && (last.seen & SEEN_RESTORE_REFUSED) != 0;
                    if late {
                        next.seen |= SEEN_WRITER_LATE_DELETE;
                    }
                    if overlap {
                        next.seen |= SEEN_WRITER_OVERLAP_DELETE;
                    }
                    if fork_win {
                        next.seen |= SEEN_WRITER_FORK_WIN;
                    }
                    if drop_win {
                        next.seen |= SEEN_WRITER_DROP_WIN;
                    }
                    if w.kept {
                        next.seen |= SEEN_WRITER_KEPT_RECOVERY;
                    }
                }
            }
        }

        if !next.named_epochs_stay_violated && !self.named_epochs_stay_step(last, &next) {
            next.named_epochs_stay_violated = true;
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("NothingNeededGone", |m: &Self, s: &State| s.nothing_needed_gone(m)),
            Property::always("KeysWrittenOnce", |_, s: &State| s.keys_written_once()),
            Property::always("HistoriesOwn", |m: &Self, s: &State| s.histories_own(m)),
            Property::always("NoAckedLost", |m: &Self, s: &State| s.no_acked_lost(m)),
            Property::always("NoIdTwice", |_, s: &State| s.no_id_twice()),
            Property::always("HeadsCurrent", |m: &Self, s: &State| s.heads_current(m)),
            Property::always("DeletedOnlyByDeletes", |m: &Self, s: &State| {
                s.deleted_only_by_deletes(m)
            }),
            Property::always("OneMaker", |m: &Self, s: &State| s.one_maker(m)),
            Property::always("NoErrors", |_, s: &State| s.no_errors()),
            Property::always("ReferencesStand", |m: &Self, s: &State| s.references_stand(m)),
            Property::always("ReferencesNamed", |m: &Self, s: &State| s.references_named(m)),
            Property::always("ReferencesRetiredMarked", |_, s: &State| {
                s.references_retired_marked()
            }),
            Property::always("RemovedStayGone", |m: &Self, s: &State| s.removed_stay_gone(m)),
            Property::always("DeletedUntaken", |m: &Self, s: &State| s.deleted_untaken(m)),
            Property::always("VersionsStay", |m: &Self, s: &State| s.versions_stay(m)),
            Property::always("DropsStay", |m: &Self, s: &State| s.drops_stay(m)),
            Property::always("MakingsKept", |m: &Self, s: &State| s.makings_kept(m)),
            Property::always("NamedEpochsStay", |_, s: &State| !s.named_epochs_stay_violated),
        ]
    }
}

// -----------------------------------------------------------------------------
// Paged-listing handoff projection (`HandoffSpec` in `specs/bucket/Bucket.tla`).

const HANDOFF_KEY_EXTENT: u8 = 1 << 0;
const HANDOFF_KEY_CHECKPOINT: u8 = 1 << 1;
const HANDOFF_KEY_DEAD: u8 = 1 << 2;
const HANDOFF_CUT_KEYS: u8 = HANDOFF_KEY_EXTENT | HANDOFF_KEY_CHECKPOINT;
const HANDOFF_ALL_KEYS: u8 = HANDOFF_CUT_KEYS | HANDOFF_KEY_DEAD;

const DELETER_WRITER: usize = 0;
const DELETER_PASS: usize = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HandoffHolder {
    Idle,
    Checking,
    Refused,
    Fork,
    Source,
    Both,
    Target,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct HandoffState {
    pub take: u8,
    pub frozen: bool,
    pub put: bool,
    pub counted: bool,
    pub holder: HandoffHolder,
    pub stage: [u8; 2],
    pub seen: [bool; 2],
    pub plan: [u8; 2],
    pub remaining: u8,
    pub late: bool,
    pub crossed: bool,
}

impl HandoffState {
    #[inline]
    pub const fn dropped_cut(&self) -> bool {
        if self.take == 2 { self.frozen } else { self.put }
    }

    /// `CutRecoverable` from `Bucket.tla`.
    pub const fn cut_recoverable(&self) -> bool {
        let needed = (self.take != 1 && !self.dropped_cut())
            || matches!(
                self.holder,
                HandoffHolder::Fork
                    | HandoffHolder::Source
                    | HandoffHolder::Both
                    | HandoffHolder::Target
            );
        !needed || (self.remaining & HANDOFF_CUT_KEYS) == HANDOFF_CUT_KEYS
    }

    /// Negation of `NoPagedTransfer` from `Bucket.tla` (`ReachesPagedTransfer`).
    pub const fn paged_transfer_reached(&self) -> bool {
        self.crossed
            && matches!(self.holder, HandoffHolder::Target)
            && self.remaining == HANDOFF_CUT_KEYS
            && self.stage[DELETER_WRITER] == 5
            && self.stage[DELETER_PASS] == 5
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HandoffAction {
    PublishPut,
    PublishCount,
    PublishTakeStart,
    PublishTakeFinish,
    HolderStep,
    List(usize),
    Decide(usize),
    Delete(usize),
}

/// Configuration for `HandoffSpec` in `specs/bucket/Bucket.tla`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct HandoffModel {
    pub transfer: bool,
    pub rules: Rules,
}

impl HandoffModel {
    /// Matches `specs/bucket/BucketHandoff.cfg`.
    pub const BUCKET_HANDOFF: Self = Self { transfer: true, rules: Rules::ALL };

    #[inline]
    const fn flat_scan(&self, d: usize) -> bool {
        if d == DELETER_WRITER { !self.rules.writer_prefixes } else { !self.rules.pass_prefixes }
    }
}

impl Model for HandoffModel {
    type State = HandoffState;
    type Action = HandoffAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![HandoffState {
            take: 0,
            frozen: false,
            put: false,
            counted: false,
            holder: if self.transfer { HandoffHolder::Source } else { HandoffHolder::Idle },
            stage: [0, 0],
            seen: [false, false],
            plan: [0, 0],
            remaining: HANDOFF_ALL_KEYS,
            late: false,
            crossed: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        // HandoffPublish
        if !s.put {
            actions.push(HandoffAction::PublishPut);
        }
        if s.put && !s.counted && (s.take == 0 || !self.rules.writer_counts) {
            actions.push(HandoffAction::PublishCount);
        }
        if s.take == 0 {
            actions.push(HandoffAction::PublishTakeStart);
        } else if s.take == 1 {
            actions.push(HandoffAction::PublishTakeFinish);
        }

        // HandoffHolder
        let holder_enabled = match s.holder {
            HandoffHolder::Idle | HandoffHolder::Source | HandoffHolder::Both => true,
            HandoffHolder::Checking => s.take != 1,
            HandoffHolder::Refused | HandoffHolder::Fork | HandoffHolder::Target => false,
        };
        if holder_enabled {
            actions.push(HandoffAction::HolderStep);
        }

        // HandoffList / HandoffDecide / HandoffDelete
        for d in [DELETER_WRITER, DELETER_PASS] {
            match s.stage[d] {
                0 => {
                    let ready = if d == DELETER_WRITER {
                        s.counted || !self.rules.writer_lists_after
                    } else {
                        s.take != 1 && s.dropped_cut()
                    };
                    if ready {
                        actions.push(HandoffAction::List(d));
                    }
                }
                1 | 2 => actions.push(HandoffAction::List(d)),
                3 => {
                    if d == DELETER_PASS || s.counted {
                        actions.push(HandoffAction::Decide(d));
                    }
                }
                4 => actions.push(HandoffAction::Delete(d)),
                _ => {}
            }
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = *s;
        match action {
            HandoffAction::PublishPut => {
                next.put = true;
            }
            HandoffAction::PublishCount => {
                next.counted = true;
            }
            HandoffAction::PublishTakeStart => {
                next.take = 1;
            }
            HandoffAction::PublishTakeFinish => {
                next.take = 2;
                next.frozen = s.put;
            }
            HandoffAction::HolderStep => match s.holder {
                HandoffHolder::Idle => {
                    next.holder = HandoffHolder::Checking;
                }
                HandoffHolder::Checking => {
                    next.holder =
                        if s.dropped_cut() { HandoffHolder::Refused } else { HandoffHolder::Fork };
                }
                HandoffHolder::Source => {
                    next.holder = HandoffHolder::Both;
                    next.crossed = s.stage[DELETER_WRITER] == 2 && s.stage[DELETER_PASS] == 2;
                }
                HandoffHolder::Both => {
                    next.holder = HandoffHolder::Target;
                    next.crossed =
                        s.crossed && s.stage[DELETER_WRITER] == 2 && s.stage[DELETER_PASS] == 2;
                }
                HandoffHolder::Refused | HandoffHolder::Fork | HandoffHolder::Target => {
                    unreachable!("HolderStep disabled for terminal holder state")
                }
            },
            HandoffAction::List(d) => match s.stage[d] {
                0 => {
                    next.stage[d] = 1;
                }
                1 => {
                    next.stage[d] = 2;
                    next.seen[d] = if self.flat_scan(d) {
                        matches!(
                            s.holder,
                            HandoffHolder::Checking
                                | HandoffHolder::Fork
                                | HandoffHolder::Both
                                | HandoffHolder::Target
                        )
                    } else {
                        !matches!(s.holder, HandoffHolder::Idle | HandoffHolder::Refused)
                    };
                }
                2 => {
                    next.stage[d] = 3;
                    next.seen[d] = s.seen[d]
                        || (self.flat_scan(d)
                            && matches!(s.holder, HandoffHolder::Source | HandoffHolder::Both));
                }
                _ => unreachable!("List disabled for stage >= 3"),
            },
            HandoffAction::Decide(d) => {
                let keep = if !s.seen[d] {
                    0
                } else if d == DELETER_PASS || self.rules.writer_keeps_recovery {
                    HANDOFF_CUT_KEYS
                } else {
                    HANDOFF_KEY_EXTENT
                };
                next.stage[d] = 4;
                next.plan[d] = HANDOFF_ALL_KEYS & !keep;
            }
            HandoffAction::Delete(d) => {
                next.stage[d] = 5;
                next.remaining = s.remaining & !s.plan[d];
                next.late = s.late || (d == DELETER_WRITER && s.take == 2);
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::always("CutRecoverable", |_, s: &HandoffState| s.cut_recoverable())]
    }
}

// -----------------------------------------------------------------------------
// Verification entry point: `run_all`.

/// Runs all 31 intact `Bucket*` models (30 `Spec` configs + `HandoffSpec`'s
/// `BucketHandoff`), all 44 `No*` rule-removal mutations, and all 27 `Reaches*`
/// reachability witnesses.
pub fn run_all(threads: usize) {
    // All 30 intact `Spec` configs + `HandoffSpec`'s `BucketHandoff`.
    for model in [
        BucketModel::BUCKET,
        BucketModel::BUCKET_CELLS,
        BucketModel::BUCKET_CELLS_VERSIONS,
        BucketModel::BUCKET_CLEANUP,
        BucketModel::BUCKET_CLEANUP_PASS,
        BucketModel::BUCKET_CLEANUP_RELOCATE,
        BucketModel::BUCKET_CLEANUP_TAKEOVER,
        BucketModel::BUCKET_CLEANUP_TAKEOVER_VER,
        BucketModel::BUCKET_COMPACTION,
        BucketModel::BUCKET_INHERIT,
        BucketModel::BUCKET_LATE_STATES,
        BucketModel::BUCKET_LAZY_OPEN,
        BucketModel::BUCKET_LAZY_OPEN_LATE,
        BucketModel::BUCKET_LAZY_OPEN_RACE,
        BucketModel::BUCKET_LOCAL_FORK,
        BucketModel::BUCKET_LOCAL_FORK_CRASH,
        BucketModel::BUCKET_LOCAL_MAKE,
        BucketModel::BUCKET_OVERLAP,
        BucketModel::BUCKET_OWN,
        BucketModel::BUCKET_PLACEMENTS,
        BucketModel::BUCKET_REFS_FORKS,
        BucketModel::BUCKET_RELOCATIONS_FORKS,
        BucketModel::BUCKET_REMOVALS,
        BucketModel::BUCKET_SPANS,
        BucketModel::BUCKET_SPANS_COLLECT,
        BucketModel::BUCKET_TAKEOVERS,
        BucketModel::BUCKET_UNRECORDED,
        BucketModel::BUCKET_VERSIONS,
        BucketModel::BUCKET_VERSIONS_TAKEOVERS,
        BucketModel::BUCKET_WAL,
    ] {
        check_intact_sym(model, threads);
    }
    let (u_handoff, _) = check_intact(HandoffModel::BUCKET_HANDOFF, threads);
    assert_eq!(u_handoff, 512);

    // All 42 `Spec` rule-removal mutations (`specs/bucket/mutations/No*.cfg`),
    // matching each `.cfg`'s exact constants, `Can`, `Rules`, and expected invariant.
    let mutations: &[(&str, BucketModel, &'static str, fn(&BucketModel, &State) -> bool)] = &[
        (
            "bucket/NoAcksBetweenCommits",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 1,
                max_mints: 1,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    mint: true,
                    span: true,
                    checkpoint: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    acks_between_commits: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoCandidatesFirst",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 1,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { version: true, restore: true, collect: true, ..CanFlags::NONE },
                rules: Rules {
                    candidates_first: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "ReferencesNamed",
            |m, s| s.references_named(m),
        ),
        (
            "bucket/NoCollectorAbandons",
            BucketModel {
                num_hosts: 1,
                num_cells: 3,
                root: 1,
                segs: 4,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 2,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags {
                    version: true,
                    drop_version: true,
                    restore: true,
                    delete: true,
                    collect: true,
                    crash: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    collector_abandons: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoErrors",
            |_, s| s.no_errors(),
        ),
        (
            "bucket/NoCollectorAbandonsVersions",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 2,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    collector_abandons: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoErrors",
            |_, s| s.no_errors(),
        ),
        (
            "bucket/NoCollectorEpochs",
            BucketModel {
                num_hosts: 2,
                num_cells: 2,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, collect: true, ..CanFlags::NONE },
                rules: Rules {
                    collector_epochs: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoCollectorReread",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    checkpoint: true,
                    collect: true,
                    late_states: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    collector_reread: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoCollectorToStateEnd",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 2,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    mint: true,
                    seg: true,
                    free: true,
                    checkpoint: true,
                    collect: true,
                    relocate: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    collector_to_state_end: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoContiguousPrefix",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ..CanFlags::NONE },
                rules: Rules {
                    contiguous_prefix: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoDeleteTokens",
            BucketModel {
                num_hosts: 2,
                num_cells: 2,
                root: 1,
                segs: 4,
                max_takes: 1,
                max_commits: 0,
                max_mints: 0,
                max_passes: 0,
                max_places: 2,
                max_crashes: 0,
                can: CanFlags { place: true, delete: true, ..CanFlags::NONE },
                rules: Rules {
                    delete_tokens: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "DeletedOnlyByDeletes",
            |m, s| s.deleted_only_by_deletes(m),
        ),
        (
            "bucket/NoDroppedNamed",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { version: true, drop_version: true, ..CanFlags::NONE },
                rules: Rules {
                    dropped_named: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "DropsStay",
            |m, s| s.drops_stay(m),
        ),
        (
            "bucket/NoEpochKeys",
            BucketModel {
                num_hosts: 2,
                num_cells: 2,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ..CanFlags::NONE },
                rules: Rules {
                    epoch_keys: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "KeysWrittenOnce",
            |_, s| s.keys_written_once(),
        ),
        (
            "bucket/NoEpochSequences",
            BucketModel {
                num_hosts: 2,
                num_cells: 2,
                root: 1,
                segs: 4,
                max_takes: 2,
                max_commits: 1,
                max_mints: 2,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, mint: true, ..CanFlags::NONE },
                rules: Rules {
                    epoch_sequences: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoIdTwice",
            |_, s| s.no_id_twice(),
        ),
        (
            "bucket/NoForksCheckVersions",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    forks_check: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoForksPending",
            BucketModel {
                num_hosts: 1,
                num_cells: 3,
                root: 1,
                segs: 4,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 2,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags {
                    version: true,
                    drop_version: true,
                    restore: true,
                    delete: true,
                    collect: true,
                    crash: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    forks_pending: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoForksRecordFirst",
            BucketModel {
                num_hosts: 1,
                num_cells: 3,
                root: 1,
                segs: 2,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags { version: true, restore: true, crash: true, ..CanFlags::NONE },
                rules: Rules {
                    forks_record_first: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "ReferencesNamed",
            |m, s| s.references_named(m),
        ),
        (
            "bucket/NoForksReferFirst",
            BucketModel {
                num_hosts: 2,
                num_cells: 3,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    version: true,
                    drop_version: true,
                    restore: true,
                    delete: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    forks_refer_first: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoForksReferFirstLocal",
            BucketModel {
                num_hosts: 2,
                num_cells: 3,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    version: true,
                    drop_version: true,
                    restore: true,
                    delete: true,
                    collect: true,
                    local_fork: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    forks_refer_first: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoForksReferFirstVersions",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    forks_refer_first: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoHeadSwap",
            BucketModel {
                num_hosts: 2,
                num_cells: 2,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ..CanFlags::NONE },
                rules: Rules {
                    head_swap: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoAckedLost",
            |m, s| s.no_acked_lost(m),
        ),
        (
            "bucket/NoMakingsKept",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags { make_local: true, commit: true, crash: true, ..CanFlags::NONE },
                rules: Rules { makings_kept: false, ..Rules::ALL },
            },
            "MakingsKept",
            |m, s| s.makings_kept(m),
        ),
        (
            "bucket/NoMakingsKeptLocalFork",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags {
                    version: true,
                    restore: true,
                    local_fork: true,
                    commit: true,
                    crash: true,
                    ..CanFlags::NONE
                },
                rules: Rules { makings_kept: false, ..Rules::ALL },
            },
            "MakingsKept",
            |m, s| s.makings_kept(m),
        ),
        (
            "bucket/NoOriginsKept",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 1,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    version: true,
                    restore: true,
                    delete: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    origins_kept: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoPrefixBeforeGet",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ack_split: true, ..CanFlags::NONE },
                rules: Rules {
                    prefix_before_get: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoAckedLost",
            |m, s| s.no_acked_lost(m),
        ),
        (
            "bucket/NoRecordBeforeUpload",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { make_local: true, commit: true, collect: true, ..CanFlags::NONE },
                rules: Rules {
                    record_before_upload: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoAckedLost",
            |m, s| s.no_acked_lost(m),
        ),
        (
            "bucket/NoReferences",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 1,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    version: true,
                    restore: true,
                    delete: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    references: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoReferencesHeld",
            BucketModel {
                num_hosts: 1,
                num_cells: 3,
                root: 1,
                segs: 1,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 2,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    version: true,
                    restore: true,
                    delete: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    references_held: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoReferencesRelisted",
            BucketModel {
                num_hosts: 1,
                num_cells: 3,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 3,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    restore: true,
                    drop_version: true,
                    checkpoint: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    references_relisted: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoRereadAfterListing",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    checkpoint: true,
                    collect: true,
                    late_states: true,
                    list_split: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    reread_after_listing: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoRetirementsMarked",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 1,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    version: true,
                    restore: true,
                    drop_version: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    retirements_marked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "ReferencesRetiredMarked",
            |_, s| s.references_retired_marked(),
        ),
        (
            "bucket/NoStateBeforeAck",
            BucketModel {
                num_hosts: 3,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 3,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, open_lazy: true, ..CanFlags::NONE },
                rules: Rules {
                    state_before_ack: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoAckedLost",
            |m, s| s.no_acked_lost(m),
        ),
        (
            "bucket/NoStatesTrusted",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    checkpoint: true,
                    collect: true,
                    late_states: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    states_trusted: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoSwapsInPlace",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    delete_root: true,
                    collect: true,
                    slow_claim: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    swaps_in_place: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "RemovedStayGone",
            |m, s| s.removed_stay_gone(m),
        ),
        (
            "bucket/NoTokens",
            BucketModel {
                num_hosts: 2,
                num_cells: 2,
                root: 1,
                segs: 4,
                max_takes: 3,
                max_commits: 0,
                max_mints: 0,
                max_passes: 0,
                max_places: 2,
                max_crashes: 1,
                can: CanFlags { place: true, crash: true, ..CanFlags::NONE },
                rules: Rules {
                    tokens: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "HeadsCurrent",
            |m, s| s.heads_current(m),
        ),
        (
            "bucket/NoVersionsAcked",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, version: true, ..CanFlags::NONE },
                rules: Rules {
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoVersionsCarried",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { version: true, ..CanFlags::NONE },
                rules: Rules {
                    versions_carried: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "VersionsStay",
            |m, s| s.versions_stay(m),
        ),
        (
            "bucket/NoVersionsKept",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    checkpoint: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules {
                    versions_kept: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoWalAcksAfterState",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 3,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, open_lazy: true, ..CanFlags::NONE },
                rules: Rules {
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoAckedLost",
            |m, s| s.no_acked_lost(m),
        ),
        (
            "bucket/NoWalFollows",
            BucketModel {
                num_hosts: 2,
                num_cells: 2,
                root: 1,
                segs: 5,
                max_takes: 3,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags { commit: true, crash: true, ..CanFlags::NONE },
                rules: Rules {
                    wal_follows: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoAckedLost",
            |m, s| s.no_acked_lost(m),
        ),
        (
            "bucket/NoWholeCommitsKept",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 4,
                max_takes: 2,
                max_commits: 1,
                max_mints: 1,
                max_passes: 0,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags { mint: true, span: true, crash: true, cut: true, ..CanFlags::NONE },
                rules: Rules {
                    whole_commits_kept: false,
                    versions_kept: false,
                    versions_carried: false,
                    versions_acked: false,
                    state_before_ack: false,
                    wal_acks_after_state: false,
                    reread_after_listing: false,
                    makings_kept: false,
                    ..Rules::ALL
                },
            },
            "NoErrors",
            |_, s| s.no_errors(),
        ),
        (
            "bucket/NoWriterCounts",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    checkpoint: true,
                    late_states: true,
                    writer_clean: true,
                    ..CanFlags::NONE
                },
                rules: Rules { writer_counts: false, makings_kept: false, ..Rules::ALL },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoWriterKeepsRecovery",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    writer_clean: true,
                    ..CanFlags::NONE
                },
                rules: Rules { writer_keeps_recovery: false, makings_kept: false, ..Rules::ALL },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
        (
            "bucket/NoWriterListsAfter",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    writer_clean: true,
                    ..CanFlags::NONE
                },
                rules: Rules { writer_lists_after: false, makings_kept: false, ..Rules::ALL },
            },
            "NothingNeededGone",
            |m, s| s.nothing_needed_gone(m),
        ),
    ];

    for &(label, model, expected_invariant, invariant) in mutations {
        check_mutation(label, model, expected_invariant, invariant, threads);
    }

    // The 2 `HandoffSpec` rule-removal mutations (`NoPassPrefixes`, `NoWriterPrefixes`).
    check_mutation(
        "bucket/NoPassPrefixes",
        HandoffModel { transfer: true, rules: Rules { pass_prefixes: false, ..Rules::ALL } },
        "CutRecoverable",
        |_, s| s.cut_recoverable(),
        threads,
    );
    check_mutation(
        "bucket/NoWriterPrefixes",
        HandoffModel { transfer: true, rules: Rules { writer_prefixes: false, ..Rules::ALL } },
        "CutRecoverable",
        |_, s| s.cut_recoverable(),
        threads,
    );

    // All 26 `Spec` reachability witnesses (`specs/bucket/mutations/Reaches*.cfg`).
    let reaches: &[(&str, BucketModel, &'static str, fn(&BucketModel, &State) -> bool)] = &[
        (
            "bucket/ReachesAckOpened",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, open_lazy: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesAckOpened",
            |_, s| (s.seen & SEEN_ACK_OPENED) != 0,
        ),
        (
            "bucket/ReachesAckRefused",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesAckRefused",
            |_, s| (s.seen & SEEN_ACK_REFUSED) != 0,
        ),
        (
            "bucket/ReachesAckUnrecorded",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, unrecorded: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesAckUnrecorded",
            |_, s| (s.seen & SEEN_ACK_UNRECORDED) != 0,
        ),
        (
            "bucket/ReachesDroppedPastEnd",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { version: true, drop_version: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesDroppedPastEnd",
            |_, s| (s.seen & SEEN_DROPPED_PAST_END) != 0,
        ),
        (
            "bucket/ReachesEagerReturn",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 3,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, open_lazy: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesEagerReturn",
            |_, s| (s.seen & SEEN_EAGER_RETURN) != 0,
        ),
        (
            "bucket/ReachesLandedAfterGet",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ack_split: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesLandedAfterGet",
            |_, s| (s.seen & SEEN_LANDED_AFTER_GET) != 0,
        ),
        (
            "bucket/ReachesLateState",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { version: true, late_states: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesLateState",
            |_, s| (s.seen & SEEN_LATE_STATE) != 0,
        ),
        (
            "bucket/ReachesLazyLateState",
            BucketModel {
                num_hosts: 3,
                num_cells: 1,
                root: 1,
                segs: 2,
                max_takes: 3,
                max_commits: 0,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { late_states: true, open_lazy: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesLazyLateState",
            |_, s| (s.seen & SEEN_LAZY_LATE_STATE) != 0,
        ),
        (
            "bucket/ReachesLocalForkFailed",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    version: true,
                    drop_version: true,
                    restore: true,
                    local_fork: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesLocalForkFailed",
            |_, s| (s.seen & SEEN_LOCAL_FORK_FAILED) != 0,
        ),
        (
            "bucket/ReachesLocalMade",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 0,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { make_local: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesLocalMade",
            |_, s| (s.seen & SEEN_LOCAL_MADE) != 0,
        ),
        (
            "bucket/ReachesMakingResumed",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 1,
                can: CanFlags { make_local: true, commit: true, crash: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesMakingResumed",
            |_, s| (s.seen & SEEN_MAKING_RESUMED) != 0,
        ),
        (
            "bucket/ReachesMidTakeSkipped",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, collect: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesMidTakeSkipped",
            |_, s| (s.seen & SEEN_MID_TAKE_SKIPPED) != 0,
        ),
        (
            "bucket/ReachesOpenRefused",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 3,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesOpenRefused",
            |_, s| (s.seen & SEEN_OPEN_REFUSED) != 0,
        ),
        (
            "bucket/ReachesPassOverUnmade",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { make_local: true, commit: true, collect: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesPassOverUnmade",
            |_, s| (s.seen & SEEN_PASS_OVER_UNMADE) != 0,
        ),
        (
            "bucket/ReachesPastEndWalked",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesPastEndWalked",
            |_, s| (s.seen & SEEN_PAST_END_WALKED) != 0,
        ),
        (
            "bucket/ReachesPastStateEnd",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 2,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    mint: true,
                    seg: true,
                    free: true,
                    checkpoint: true,
                    collect: true,
                    relocate: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesPastStateEnd",
            |_, s| (s.seen & SEEN_PAST_STATE_END) != 0,
        ),
        (
            "bucket/ReachesRelocatedFreed",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 1,
                max_commits: 2,
                max_mints: 1,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    mint: true,
                    seg: true,
                    relocate: true,
                    checkpoint: true,
                    collect: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesRelocatedFreed",
            |m, s| !s.nothing_relocated_freed(m),
        ),
        (
            "bucket/ReachesRereadChanged",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, collect: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesRereadChanged",
            |_, s| (s.seen & SEEN_REREAD_CHANGED) != 0,
        ),
        (
            "bucket/ReachesTakenAfterListing",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, collect: true, list_split: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesTakenAfterListing",
            |_, s| (s.seen & SEEN_TAKEN_AFTER_LISTING) != 0,
        ),
        (
            "bucket/ReachesUploadBeforeState",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 3,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags { commit: true, open_lazy: true, ..CanFlags::NONE },
                rules: Rules::ALL,
            },
            "ReachesUploadBeforeState",
            |_, s| (s.seen & SEEN_UPLOAD_BEFORE_STATE) != 0,
        ),
        (
            "bucket/ReachesDropWin",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    writer_clean: true,
                    writer_seen: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesDropWin",
            |_, s| (s.seen & SEEN_WRITER_DROP_WIN) != 0,
        ),
        (
            "bucket/ReachesLateDelete",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    checkpoint: true,
                    writer_clean: true,
                    writer_seen: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesLateDelete",
            |_, s| (s.seen & SEEN_WRITER_LATE_DELETE) != 0,
        ),
        (
            "bucket/ReachesOverlapDelete",
            BucketModel {
                num_hosts: 1,
                num_cells: 1,
                root: 1,
                segs: 2,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 1,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    checkpoint: true,
                    collect: true,
                    writer_clean: true,
                    writer_seen: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesOverlapDelete",
            |_, s| (s.seen & SEEN_WRITER_OVERLAP_DELETE) != 0,
        ),
        (
            "bucket/ReachesWriterCounts",
            BucketModel {
                num_hosts: 2,
                num_cells: 1,
                root: 1,
                segs: 2,
                max_takes: 2,
                max_commits: 1,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    checkpoint: true,
                    late_states: true,
                    writer_clean: true,
                    writer_seen: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesWriterCounts",
            |_, s| (s.seen & SEEN_WRITER_COUNT_REFUSED) != 0,
        ),
        (
            "bucket/ReachesWriterKeepsRecovery",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    writer_clean: true,
                    writer_seen: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesWriterKeepsRecovery",
            |_, s| (s.seen & SEEN_WRITER_KEPT_RECOVERY) != 0,
        ),
        (
            "bucket/ReachesWriterListsAfter",
            BucketModel {
                num_hosts: 1,
                num_cells: 2,
                root: 1,
                segs: 2,
                max_takes: 1,
                max_commits: 2,
                max_mints: 0,
                max_passes: 0,
                max_places: 0,
                max_crashes: 0,
                can: CanFlags {
                    commit: true,
                    version: true,
                    drop_version: true,
                    restore: true,
                    checkpoint: true,
                    writer_clean: true,
                    writer_seen: true,
                    ..CanFlags::NONE
                },
                rules: Rules::ALL,
            },
            "ReachesWriterListsAfter",
            |_, s| (s.seen & SEEN_WRITER_FORK_WIN) != 0,
        ),
    ];

    for &(label, model, witness_name, witness) in reaches {
        check_reaches(label, model, witness_name, witness, threads);
    }

    // The `HandoffSpec` reachability witness (`ReachesPagedTransfer`).
    check_reaches(
        "bucket/ReachesPagedTransfer",
        HandoffModel::BUCKET_HANDOFF,
        "ReachesPagedTransfer",
        |_, s| s.paged_transfer_reached(),
        threads,
    );
}
