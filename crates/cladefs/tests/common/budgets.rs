// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the control RPCs' latency budgets (board 16307), as the tests that time them judge
//! them: the daemon of a test's process on a file bucket spacing writes as GCS does
//! (`tests/latency_budget.rs`), and the madsim world on a bucket spacing them so
//! (`tests/madsim.rs`).
//!
//! Every control RPC a VM's boot makes is to answer within [`BUDGET`], at the Ordered and the Fast
//! WAL levels alike: a boot's cell work under 100 ms (doc-33, "Cells made off the bucket path").
//! Nor may it wait out the bucket's write spacing at all ([`SPACED`]): doc-33 takes a cell with one
//! record CAS and writes of new keys, and makes cells on the host, their heads created in the
//! background, so no control RPC's path asks a key written within the spacing to wait
//! (specs/bucket's BucketLocalMake and BucketLocalFork), however short the spacing.
//! An RPC that misses either fails its test, unless `tests/budget-known` lists it, under the open
//! task that brings it within: then it is said, as a known failure, and fails the test the day it
//! meets them, so that the list can't keep an entry its fix made stale (as xfstests'
//! `KNOWN_FAILURES` do). Nothing is hidden: every RPC runs and is timed in every run, and the
//! report says each.

// Each test crate including it uses its own part: a daemon's times its calls, the simulation's
// awaits them.
#![allow(dead_code)]

use std::time::Duration;

/// What each control RPC of a VM's boot may take, at every level.
pub const BUDGET: Duration = Duration::from_millis(100);

/// A wait in `rewritable` longer than this is one for the bucket's write spacing, which no control
/// RPC may make: one shorter is a write let go at once, the time to ask (the histogram's first
/// bucket, `le="0.001"`).
pub const SPACED: &str = "0.001";

/// The control service's name, as the daemon's metrics label its calls.
const CONTROL: &str = "cladefs.cladefsd.v1.Cladefsd";

/// The control RPCs whose budgets are checked: those of a VM's boot, and its end.
pub const RPCS: [&str; 7] =
    ["CreateCell", "ForkCell", "PlaceCell", "ResizeCell", "StatCell", "ServeMemory", "DeleteCell"];

/// The RPCs known over their budgets, a line each: `board N WORLD LEVEL RPC`.
const KNOWN: &str = include_str!("../budget-known");

/// Where a budget is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum World {
    /// A daemon of the test's process on a file bucket (`tests/latency_budget.rs`).
    Daemon,
    /// The madsim world, in simulated time (`tests/madsim.rs`).
    Madsim,
    /// A daemon of the test's process on a real bucket, such as GCS's (`CLADEFS_BUDGET_BUCKET`,
    /// scripts/gcs-budgets.sh): never listed known, so that every RPC over its budget fails.
    Real,
}

impl World {
    fn name(self) -> &'static str {
        match self {
            World::Daemon => "daemon",
            World::Madsim => "madsim",
            World::Real => "real",
        }
    }
}

/// The level a cell's guest's fsync waits for (doc-12, doc-29).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ordered,
    FastWal,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Ordered => "ordered",
            Level::FastWal => "fast-wal",
        }
    }
}

/// An RPC `tests/budget-known` lists: the task that brings it within its budget, and where.
struct Known {
    task: String,
    world: String,
    level: String,
    rpc: String,
}

/// What `tests/budget-known` lists. Panics on a line that is none.
fn known() -> Vec<Known> {
    let lines = KNOWN.lines().enumerate().map(|(at, line)| (at + 1, line.trim()));
    (lines.filter(|(_, line)| !line.is_empty() && !line.starts_with('#')))
        .map(|(number, line)| match line.split_whitespace().collect::<Vec<_>>()[..] {
            [
                "board",
                task,
                world @ ("daemon" | "madsim"),
                level @ ("ordered" | "fast-wal"),
                rpc,
            ] if task.parse::<u64>().is_ok() && RPCS.contains(&rpc) => Known {
                task: format!("board {task}"),
                world: world.to_owned(),
                level: level.to_owned(),
                rpc: rpc.to_owned(),
            },
            _ => panic!(
                "budget-known:{number}: not `board N WORLD LEVEL RPC`, WORLD daemon or madsim, \
                 LEVEL ordered or fast-wal, RPC a budgeted one: {line:?}"
            ),
        })
        .collect()
}

/// An RPC of a run, as long as it took, and how many of its waits in `rewritable` were for the
/// bucket's write spacing ([`SPACED`]).
struct Timed {
    rpc: &'static str,
    took: Duration,
    spaced: u64,
}

/// The RPCs of a run of a world at a level, as long as each took.
pub struct Timings {
    world: World,
    level: Level,
    took: Vec<Timed>,
}

impl Timings {
    pub fn new(world: World, level: Level) -> Self {
        Self { world, level, took: Vec::new() }
    }

    /// `rpc`, one of [`RPCS`], took `took`.
    pub fn took(&mut self, rpc: &'static str, took: Duration) {
        assert!(RPCS.contains(&rpc), "{rpc}: no budgeted RPC");
        self.took.push(Timed { rpc, took, spaced: 0 });
    }

    /// Each RPC's waits for the bucket's write spacing, between `before` and `after`, the daemon's
    /// metrics as of the run's start and end (`cladefsd_bucket_rewritable_wait_seconds`, board
    /// 16307): each RPC is made once in a run. The metrics are the process's: another test's
    /// calls on a spaced bucket, in the process beside it, would count too (nextest runs each test
    /// in a process of its own).
    pub fn spaced_between(&mut self, before: &str, after: &str) {
        for timed in &mut self.took {
            let spaced = |metrics: &str| {
                let count = rewritable(metrics, timed.rpc, "count", "");
                count - rewritable(metrics, timed.rpc, "bucket", &format!(",le=\"{SPACED}\""))
            };
            timed.spaced = (spaced(after) - spaced(before)) as u64;
        }
    }

    /// How many waits in `rewritable` the daemon's `metrics` charge to calls of the control API's
    /// `rpc`.
    pub fn charged(metrics: &str, rpc: &str) -> f64 {
        rewritable(metrics, rpc, "count", "")
    }

    /// Times `call`, an RPC of `rpc`'s, and gives back what it answered.
    pub fn time<T>(&mut self, rpc: &'static str, call: impl FnOnce() -> T) -> T {
        let began = std::time::Instant::now();
        let answered = call();
        self.took(rpc, began.elapsed());
        answered
    }

    /// Says each RPC's time on stderr, and panics, saying why, if an RPC missed its budget that
    /// `tests/budget-known` doesn't list for this world and level, or one it lists met it, or one
    /// it lists wasn't timed. `skipped` are the RPCs the world can't serve (the madsim world
    /// serves no VM's memory), whose lines are not looked for.
    pub fn judge(&self, skipped: &[&str]) {
        let (world, level) = (self.world.name(), self.level.name());
        let known: Vec<Known> = (known().into_iter())
            .filter(|known| known.world == world && known.level == level)
            .collect();
        let mut problems = Vec::new();
        let mut report = format!(
            "control RPCs' budgets ({world}, {level}, {BUDGET:?} each, no wait for the bucket's \
             write spacing):\n"
        );
        for &Timed { rpc, took, spaced } in &self.took {
            let listed = known.iter().find(|known| known.rpc == rpc);
            let missed = match (took > BUDGET, spaced) {
                (false, 0) => None,
                (true, 0) => Some(format!("took {took:?}, over its budget, {BUDGET:?}")),
                (false, _) => Some(format!("waited {spaced} times for the bucket's write spacing")),
                (true, _) => Some(format!(
                    "took {took:?}, over its budget, {BUDGET:?}, waiting {spaced} times for the \
                     bucket's write spacing"
                )),
            };
            let verdict = match (missed, listed) {
                (None, None) => "within".to_owned(),
                (Some(_), Some(known)) => format!("missed, known ({})", known.task),
                (Some(missed), None) => {
                    problems.push(format!("{rpc} {missed}"));
                    "MISSED".to_owned()
                }
                (None, Some(known)) => {
                    problems.push(format!(
                        "{rpc} met its budget ({took:?}, no spaced wait): drop `{} {world} {level} \
                         {rpc}` from tests/budget-known",
                        known.task
                    ));
                    "within, though listed known".to_owned()
                }
            };
            report.push_str(&format!("  {rpc:<12} {took:>12.1?}  {spaced} spaced  {verdict}\n"));
        }
        for known in &known {
            let timed = self.took.iter().any(|timed| timed.rpc == known.rpc);
            if !timed && !skipped.contains(&known.rpc.as_str()) {
                problems.push(format!(
                    "tests/budget-known lists {} {world} {level} {}, which this run timed not",
                    known.task, known.rpc
                ));
            }
        }
        eprintln!("{report}");
        assert!(problems.is_empty(), "{report}\n{}", problems.join("\n"));
    }
}

/// The value of the series `what` of the histogram of what calls of the control API's `rpc` waited
/// in `rewritable` (`count`, or `bucket` with `le` its bound's label), as the daemon's `metrics`
/// say.
fn rewritable(metrics: &str, rpc: &str, what: &str, le: &str) -> f64 {
    let series = format!(
        "cladefsd_bucket_rewritable_wait_seconds_{what}{{service=\"{CONTROL}\",method=\"{rpc}\"{le}}} "
    );
    let value = metrics.lines().find_map(|line| line.strip_prefix(series.as_str()));
    value.unwrap_or_else(|| panic!("no {series}in the daemon's metrics")).parse().unwrap()
}
