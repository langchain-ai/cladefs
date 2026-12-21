// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the control RPCs' latency budgets (board 16307), as the tests that time them judge
//! them: the daemon of a test's process on a file bucket spacing writes as GCS does
//! (`tests/latency_budget.rs`), and the madsim world on a bucket spacing them so
//! (`tests/madsim.rs`).
//!
//! Every control RPC a VM's boot makes is to answer within [`BUDGET`], at the Ordered and the Fast
//! WAL levels alike: a boot's cell work under 100 ms.
//! An RPC that misses fails its test, unless `tests/budget-known` lists it, under the open
//! task that brings it within: then it is said, as a known failure, and fails the test the day it
//! meets it, so that the list can't keep an entry its fix made stale (as xfstests'
//! `KNOWN_FAILURES` do). Nothing is hidden: every RPC runs and is timed in every run, and the
//! report says each.

// Each test crate including it uses its own part: a daemon's times its calls, the simulation's
// awaits them.
#![allow(dead_code)]

use std::time::Duration;

/// What each control RPC of a VM's boot may take, at every level.
pub const BUDGET: Duration = Duration::from_millis(100);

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

/// The level a cell's guest's fsync waits for (doc-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ordered,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Ordered => "ordered",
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
            ["board", task, world @ ("daemon" | "madsim"), level @ "ordered", rpc]
                if task.parse::<u64>().is_ok() && RPCS.contains(&rpc) =>
            {
                Known {
                    task: format!("board {task}"),
                    world: world.to_owned(),
                    level: level.to_owned(),
                    rpc: rpc.to_owned(),
                }
            }
            _ => panic!(
                "budget-known:{number}: not `board N WORLD LEVEL RPC`, WORLD daemon or madsim, \
                 LEVEL ordered, RPC a budgeted one: {line:?}"
            ),
        })
        .collect()
}

/// An RPC of a run, as long as it took.
struct Timed {
    rpc: &'static str,
    took: Duration,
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
        self.took.push(Timed { rpc, took });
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
        let mut report = format!("control RPCs' budgets ({world}, {level}, {BUDGET:?} each):\n");
        for &Timed { rpc, took } in &self.took {
            let listed = known.iter().find(|known| known.rpc == rpc);
            let missed =
                (took > BUDGET).then(|| format!("took {took:?}, over its budget, {BUDGET:?}"));
            let verdict = match (missed, listed) {
                (None, None) => "within".to_owned(),
                (Some(_), Some(known)) => format!("missed, known ({})", known.task),
                (Some(missed), None) => {
                    problems.push(format!("{rpc} {missed}"));
                    "MISSED".to_owned()
                }
                (None, Some(known)) => {
                    problems.push(format!(
                        "{rpc} met its budget ({took:?}): drop `{} {world} {level} {rpc}` from \
                         tests/budget-known",
                        known.task
                    ));
                    "within, though listed known".to_owned()
                }
            };
            report.push_str(&format!("  {rpc:<12} {took:>12.1?}  {verdict}\n"));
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
