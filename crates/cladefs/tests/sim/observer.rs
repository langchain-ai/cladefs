// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Protocol-level `StateTrace` observer and runtime coverage tracker.
//!
//! Guides `fuzz_engine::run_stateful` across abstract protocol states and transitions that code
//! edge counters alone cannot distinguish (e.g., Peer WAL `Attached` vs `Handoff` vs `Failover`
//! vs `DoubleLossHeld`, bucket `BlackHole` vs `Healthy`, unsure extents during takeover/crash).

use super::config::{BucketFaultLevel, ClusterConfig};
use super::coverage_guards::{BucketBackend, SimCellKind, SimFsync};
use super::ops::Op;
use fuzz_engine::StateTrace;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::hash::Hash;

/// Coarse outcome classification for one executed [`Op`].
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Skipped,
    Committed { uploaded: bool, wal: bool },
    Forked { cross_host: bool, ephemeral: bool, cross_tenant: bool },
    WalHeldRefused,
    GaveUp,
    Refused(i32),
    Failed { at_commit: bool, errno: i32 },
}

impl Outcome {
    pub fn refused(status: &tonic::Status) -> Self {
        Self::Refused(status.code() as i32)
    }
}

/// Abstract Peer WAL lifecycle phase for `Fsync::Wal` cells (mirrors `spec_models::peer_wal`).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum WalPhase {
    NotWal,
    Detached,
    Attached { cross_zone: bool },
    BackupDraining,
    BackupFailed,
    WriterLostLocal,
    DoubleLossHeld,
    DeclaredLost,
}

/// Compact bit-packed abstract state of a cell before/after a step.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct CellAbstractState {
    pub bits: u32,
    pub wal_phase: WalPhase,
}

/// Active cluster fault combination at the time of a step.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct ActiveFaults {
    pub bucket: BucketFaultLevel,
    pub net_partitioned: bool,
    pub disk_faults: bool,
    pub nvme_latency: bool,
    pub buggify: bool,
    pub down_hosts: u8,
}

#[derive(Clone, Copy, Debug, Hash)]
pub struct StepObservation {
    pub op_tag: u8,
    pub outcome: Outcome,
    pub before: Option<CellAbstractState>,
    pub after: Option<CellAbstractState>,
    pub faults: ActiveFaults,
}

/// Accumulated runtime reachability report used by self-check tests to prove the corpus reaches
/// every active mode, op family, Peer WAL phase, and `BUGGIFY` site.
#[derive(Clone, Debug, Default)]
pub struct CoverageReport {
    pub ops_executed: BTreeSet<u8>,
    pub fsync_modes: BTreeSet<SimFsync>,
    pub cell_kinds: BTreeSet<SimCellKind>,
    pub bucket_backends: BTreeSet<BucketBackend>,
    pub wal_phases: BTreeSet<WalPhase>,
    pub milestones: BTreeSet<&'static str>,
    pub ops_total: u64,
    pub ops_effective: u64,
    pub ops_skipped: u64,
    pub ops_refused: u64,
    pub ops_failed: u64,
    /// Per-op `(effective, skipped)` step counts.
    pub op_stats: BTreeMap<&'static str, (u64, u64)>,
    pub milestone_counts: BTreeMap<&'static str, u64>,
    /// Per `buggify!` site `(asked, fired)` counts.
    pub buggify_sites: BTreeMap<(&'static str, u32), (u64, u64)>,
}

impl CoverageReport {
    pub fn record_buggify_sites(&mut self, sites: Vec<((&'static str, u32), u64, u64)>) {
        for (site, asked, fired) in sites {
            let entry = self.buggify_sites.entry(site).or_default();
            entry.0 = entry.0.saturating_add(asked);
            entry.1 = entry.1.saturating_add(fired);
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.ops_executed.extend(other.ops_executed.iter().copied());
        self.fsync_modes.extend(other.fsync_modes.iter().copied());
        self.cell_kinds.extend(other.cell_kinds.iter().copied());
        self.bucket_backends.extend(other.bucket_backends.iter().copied());
        self.wal_phases.extend(other.wal_phases.iter().copied());
        self.milestones.extend(other.milestones.iter().copied());
        self.ops_total = self.ops_total.saturating_add(other.ops_total);
        self.ops_effective = self.ops_effective.saturating_add(other.ops_effective);
        self.ops_skipped = self.ops_skipped.saturating_add(other.ops_skipped);
        self.ops_refused = self.ops_refused.saturating_add(other.ops_refused);
        self.ops_failed = self.ops_failed.saturating_add(other.ops_failed);
        for (&name, &(eff, skip)) in &other.op_stats {
            let entry = self.op_stats.entry(name).or_default();
            entry.0 = entry.0.saturating_add(eff);
            entry.1 = entry.1.saturating_add(skip);
        }
        for (&m, &c) in &other.milestone_counts {
            let entry = self.milestone_counts.entry(m).or_default();
            *entry = entry.saturating_add(c);
        }
        for (&site, &(asked, fired)) in &other.buggify_sites {
            let entry = self.buggify_sites.entry(site).or_default();
            entry.0 = entry.0.saturating_add(asked);
            entry.1 = entry.1.saturating_add(fired);
        }
    }

    /// Formats a concise human-readable execution-quality report (effective-op ratio,
    /// highest-skip ops, protocol milestones, and `BUGGIFY` site hits).
    #[allow(dead_code)]
    pub fn format_diagnostics(&self, harness: &str) -> String {
        let mut out = String::new();
        let eff_pct = if self.ops_total == 0 {
            0.0
        } else {
            (self.ops_effective as f64 * 100.0) / (self.ops_total as f64)
        };
        let skip_pct = if self.ops_total == 0 {
            0.0
        } else {
            (self.ops_skipped as f64 * 100.0) / (self.ops_total as f64)
        };
        let sites_asked = self.buggify_sites.len();
        let sites_fired = self.buggify_sites.values().filter(|(_, f)| *f > 0).count();
        let total_fired: u64 = self.buggify_sites.values().map(|(_, f)| *f).sum();
        let _ = writeln!(
            out,
            "sim-diag[{harness}]: ops={total} effective={eff} ({eff_pct:.1}%) skipped={skip} ({skip_pct:.1}%) \
             refused={refused} failed={failed} unique_ops={uops}/{total_ops} milestones={ms} \
             buggify_sites={sites_fired}/{sites_asked} fired_total={total_fired}",
            total = self.ops_total,
            eff = self.ops_effective,
            skip = self.ops_skipped,
            refused = self.ops_refused,
            failed = self.ops_failed,
            uops = self.ops_executed.len(),
            total_ops = super::ops::Op::VARIANT_COUNT,
            ms = self.milestones.len(),
        );
        // Top 6 highest-skip ops (min 50 attempts) so blind/no-op ops stand out immediately.
        let mut skip_rank: Vec<_> = self
            .op_stats
            .iter()
            .filter_map(|(&name, &(eff, skip))| {
                let n = eff + skip;
                (n >= 50 && skip > 0).then_some((skip as f64 / n as f64, name, eff, skip))
            })
            .collect();
        skip_rank.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| b.3.cmp(&a.3)));
        if !skip_rank.is_empty() {
            let _ = write!(out, "  top-skip-ops:");
            for (ratio, name, eff, skip) in skip_rank.into_iter().take(6) {
                let _ = write!(out, " {name}={:.0}%({eff}/{tot})", ratio * 100.0, tot = eff + skip);
            }
            let _ = writeln!(out);
        }
        // Milestones sorted by count descending.
        if !self.milestone_counts.is_empty() {
            let mut ms: Vec<_> = self.milestone_counts.iter().map(|(&k, &v)| (v, k)).collect();
            ms.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
            let _ = write!(out, "  milestones:");
            for (count, name) in ms {
                let _ = write!(out, " {name}={count}");
            }
            let _ = writeln!(out);
        }
        // Peer WAL BUGGIFY sites specifically, plus any asked-but-never-fired sites.
        let peer_wal_sites: Vec<_> =
            self.buggify_sites.iter().filter(|((file, _), _)| file.contains("peer_wal")).collect();
        if !peer_wal_sites.is_empty() {
            let _ = write!(out, "  peer-wal-buggify:");
            for ((file, line), (asked, fired)) in peer_wal_sites {
                let short = file.rsplit('/').next().unwrap_or(file);
                let _ = write!(out, " {short}:{line}={fired}/{asked}");
            }
            let _ = writeln!(out);
        }
        let cold_sites: Vec<_> = self
            .buggify_sites
            .iter()
            .filter(|(_, (asked, fired))| *asked > 0 && *fired == 0)
            .collect();
        if !cold_sites.is_empty() {
            let _ = write!(out, "  buggify-never-fired({}):", cold_sites.len());
            for ((file, line), (asked, _)) in cold_sites.into_iter().take(8) {
                let short = file.rsplit('/').next().unwrap_or(file);
                let _ = write!(out, " {short}:{line}(asked={asked})");
            }
            let _ = writeln!(out);
        }
        out
    }
}

pub struct ProtocolObserver<'a> {
    trace: &'a mut StateTrace,
    last: &'a mut Option<StepObservation>,
    pub report: &'a mut CoverageReport,
}

impl<'a> ProtocolObserver<'a> {
    pub fn init(
        trace: &'a mut StateTrace,
        last: &'a mut Option<StepObservation>,
        report: &'a mut CoverageReport,
        config: &ClusterConfig,
    ) -> Self {
        report.bucket_backends.insert(config.bucket);
        trace.observe(("config", config.state_key()));
        Self { trace, last, report }
    }

    pub fn from_parts(
        trace: &'a mut StateTrace,
        last: &'a mut Option<StepObservation>,
        report: &'a mut CoverageReport,
    ) -> Self {
        Self { trace, last, report }
    }

    pub fn observe(&mut self, tuple: impl Hash) {
        self.trace.observe(tuple);
    }

    pub fn milestone(&mut self, name: &'static str) {
        self.report.milestones.insert(name);
        let c = self.report.milestone_counts.entry(name).or_default();
        *c = c.saturating_add(1);
        self.trace.observe(("milestone", name));
    }

    pub fn note_cell_created(&mut self, kind: SimCellKind, fsync: SimFsync) {
        self.report.cell_kinds.insert(kind);
        self.report.fsync_modes.insert(fsync);
    }

    pub fn note_wal_phase(&mut self, phase: WalPhase) {
        self.report.wal_phases.insert(phase);
    }

    pub fn record_step(&mut self, op: &Op, step: StepObservation) {
        self.report.ops_total = self.report.ops_total.saturating_add(1);
        let stat = self.report.op_stats.entry(op.name()).or_default();
        if step.outcome == Outcome::Skipped {
            self.report.ops_skipped = self.report.ops_skipped.saturating_add(1);
            stat.1 = stat.1.saturating_add(1);
            // Signal-pure StateTrace (`libvoidstar`/Falsum discipline): never emit state tuples
            // or transitions for `Outcome::Skipped` no-ops, which otherwise flood `StateMap` with
            // rarity-1 noise and dilute genuinely rare protocol milestones.
            return;
        }
        self.report.ops_effective = self.report.ops_effective.saturating_add(1);
        stat.0 = stat.0.saturating_add(1);
        self.report.ops_executed.insert(op.tag());
        match step.outcome {
            Outcome::Refused(_) | Outcome::WalHeldRefused => {
                self.report.ops_refused = self.report.ops_refused.saturating_add(1);
            }
            Outcome::Failed { .. } | Outcome::GaveUp => {
                self.report.ops_failed = self.report.ops_failed.saturating_add(1);
            }
            Outcome::Done
            | Outcome::Skipped
            | Outcome::Committed { .. }
            | Outcome::Forked { .. } => {}
        }
        if let Some(after) = step.after {
            self.report.wal_phases.insert(after.wal_phase);
        }
        // Compact, high-signal protocol observations (Antithesis/Falsum discipline):
        // Avoid Cartesian `(prev_op, curr_op)` pairs across 52 op tags (which explode to millions
        // of trivial tuples and bloat the corpus to >50% admission). Instead observe:
        // 1. `(op_tag, outcome)` — every distinct operation outcome reached;
        // 2. `(op_tag, fault_flags)` — effective ops executed under active faults;
        // 3. `after` cell abstract state under fault regime;
        // 4. `before -> after` transitions ONLY when the cell's abstract state actually changed.
        let blackholed = step.faults.bucket == BucketFaultLevel::BlackHole;
        let has_down = step.faults.down_hosts > 0;
        self.trace.observe(("op_outcome", step.op_tag, step.outcome));
        if blackholed || has_down || step.faults.net_partitioned || step.faults.disk_faults {
            self.trace.observe((
                "op_under_fault",
                step.op_tag,
                blackholed,
                has_down,
                step.faults.net_partitioned,
                step.faults.disk_faults,
            ));
        }
        if let Some(after) = step.after {
            self.trace.observe(("cell_state", after, blackholed, has_down));
            if let Some(before) = step.before
                && before != after
            {
                self.trace.observe_transition(
                    (before.wal_phase, before.bits & 0x3f),
                    (after.wal_phase, after.bits & 0x3f, blackholed, has_down),
                );
            }
        }
        let _ = self.last.replace(step);
    }

    /// Forwards production `bucket_cell::buggify` probes, `probe_max` watermarks, and `sometimes!`
    /// evaluations collected since the previous step into `fuzz_engine::StateTrace` at the current
    /// step index.
    pub fn drain_production_guidance(&mut self) {
        let (counts, max_values, sometimes) = bucket_cell::buggify::drain_guidance();
        for (name, count) in counts {
            self.trace.observe_probe(("prod_probe", name), count);
        }
        for (name, val) in max_values {
            self.trace.observe_max(("prod_max", name), val);
        }
        for (id, _reached, passed) in sometimes {
            self.trace.observe_sometimes(id, passed);
        }
    }
}
