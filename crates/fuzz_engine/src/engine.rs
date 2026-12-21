// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzzing loop, corpus management, seed loading, and crash minimization.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::alloc::HeapGuard;
use crate::mutator::{
    Dictionary, RecordMutOp, RecordOpStats, Rng, generate_i2s_candidates, mutate,
    mutate_records_guided,
};
use crate::running::{Running, Watchdog};
use crate::sancov::{CmpEntry, CmpLogGuard, CoverageMap, EdgeBuckets, sancov_active};
use crate::state::{MaxFrontier, SometimesTracker, StateMap, StateTrace};

/// Optional fixed-width schedule tape layout (`header_bytes + N * record_bytes`) enabling
/// record-aligned mutations and record-first crash minimization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordLayout {
    pub header_bytes: usize,
    pub record_bytes: usize,
}

/// Configuration for a coverage-guided fuzzing run.
#[derive(Clone, Debug)]
pub struct FuzzConfig {
    /// Human-readable target name shown in logs and crash reproducers.
    pub name: String,
    /// Maximum byte length of mutated inputs.
    pub max_len: usize,
    /// Per-input live heap budget in bytes when [`crate::BoundedAlloc`] is installed (`0` = off).
    pub heap_limit_bytes: usize,
    /// Maximum fuzzing duration (overridden by `CLADEFS_FUZZ_SECS` when set).
    pub max_duration: Duration,
    /// Optional hard cap on fuzzing iterations (overridden by `CLADEFS_FUZZ_ITERS` when set).
    pub max_iters: Option<u64>,
    /// The longest one input may run, past which it is reported as a hang and the process ends
    /// (overridden by `CLADEFS_FUZZ_INPUT_SECS` when set): [`FuzzConfig::max_duration`] is checked
    /// between inputs, which a hung one never reaches (board 17911).
    pub input_timeout: Duration,
    /// Deterministic PRNG seed (overridden by `CLADEFS_FUZZ_SEED` when set).
    pub seed: u64,
    /// Programmatic initial seeds.
    pub seeds: Vec<Vec<u8>>,
    /// Directories to recursively load seed files from (e.g. `formats/extent-frame`).
    pub seed_dirs: Vec<PathBuf>,
    /// Optional persistent corpus directory to load from and save new coverage inputs into: this
    /// harness's own, under `CLADEFS_FUZZ_CORPUS_DIR` (see [`FuzzConfig::new`]).
    pub corpus_dir: Option<PathBuf>,
    /// Optional directory where crash artifacts are written.
    pub artifact_dir: Option<PathBuf>,
    /// Optional static dictionary tokens (magic bytes, protocol tags, etc.).
    pub dictionary: Vec<Vec<u8>>,
    /// Whether the state tuples a [`run_stateful`] target observes guide the run. `false` still
    /// counts them, for [`FuzzStats::state_features`], but neither keeps an input for one nor
    /// schedules by them: the edges-only baseline their effect is measured against.
    pub state_feedback: bool,
    /// The most distinct state tuples the run tracks ([`crate::state`]); past it, none is novel.
    pub max_state_features: usize,
    /// Optional structured record layout for schedule-tape fuzzers.
    pub record_layout: Option<RecordLayout>,
    /// SanCov edge bucketing mode (`Afl` for stateless parsers, `Presence` for stateful simulators).
    pub edge_buckets: EdgeBuckets,
}

impl FuzzConfig {
    /// Creates a default configuration for `name`, reading environment overrides:
    /// - `CLADEFS_FUZZ_SECS`: duration in seconds (default: `3` under `--config=fuzz`, `1` without)
    /// - `CLADEFS_FUZZ_ITERS`: optional iteration cap (default: unlimited under `--config=fuzz`,
    ///   `256` without SanCov so normal `bazel test` stays fast)
    /// - `CLADEFS_FUZZ_INPUT_SECS`: the longest one input may run, in seconds (default: `60`, far
    ///   past any harness's inputs and short of Bazel's timeout of a fuzz test)
    /// - `CLADEFS_FUZZ_SEED`: deterministic u64 seed (default: `0x5eed_c1ad_ef50_0001`)
    /// - `CLADEFS_FUZZ_CORPUS_DIR`: optional persistent corpus directory, each harness's inputs in
    ///   a directory of its own there, named for it ([`corpus_name`]), so that one directory kept
    ///   from night to night serves every harness of every target (Hunt, board 17468)
    /// - `CLADEFS_FUZZ_ARTIFACT_DIR`: optional directory for saving minimized crash artifacts
    /// - `CLADEFS_FUZZ_STATE`: `0` turns state-novelty feedback off
    ///   ([`FuzzConfig::state_feedback`])
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        let active = sancov_active();
        let default_secs = if active { 3 } else { 1 };
        let secs = env_u64("CLADEFS_FUZZ_SECS").unwrap_or(default_secs);
        let max_iters = match env_u64("CLADEFS_FUZZ_ITERS") {
            Some(0) => None,
            Some(n) => Some(n),
            None if active => None,
            None => Some(256),
        };
        let input_secs = env_u64("CLADEFS_FUZZ_INPUT_SECS").unwrap_or(60);
        let seed = env_u64("CLADEFS_FUZZ_SEED").unwrap_or(0x5eed_c1ad_ef50_0001);
        let corpus_dir = std::env::var_os("CLADEFS_FUZZ_CORPUS_DIR")
            .filter(|v| !v.is_empty())
            .map(|dir| PathBuf::from(dir).join(corpus_name(&name)));
        let artifact_dir = std::env::var_os("CLADEFS_FUZZ_ARTIFACT_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        Self {
            name,
            max_len: 64 * 1024,
            heap_limit_bytes: 64 * 1024 * 1024,
            max_duration: Duration::from_secs(secs),
            max_iters,
            input_timeout: Duration::from_secs(input_secs),
            seed,
            seeds: Vec::new(),
            seed_dirs: Vec::new(),
            corpus_dir,
            artifact_dir,
            dictionary: Vec::new(),
            state_feedback: env_u64("CLADEFS_FUZZ_STATE") != Some(0),
            max_state_features: 1 << 16,
            record_layout: None,
            edge_buckets: EdgeBuckets::Afl,
        }
    }

    /// Configures record-aligned schedule mutations, record-first crash minimization, and
    /// defaults SanCov edge bucketing to [`EdgeBuckets::Presence`] to prevent polling/retry loop
    /// hit-count jitter from bloating the corpus (Falsum's default for distributed simulators).
    pub fn record_layout(mut self, header_bytes: usize, record_bytes: usize) -> Self {
        self.record_layout =
            (record_bytes > 0).then_some(RecordLayout { header_bytes, record_bytes });
        if self.record_layout.is_some() {
            self.edge_buckets = EdgeBuckets::Presence;
        }
        self
    }

    /// Explicitly overrides SanCov edge bucketing (`Afl` vs `Presence`).
    pub fn edge_buckets(mut self, edge_buckets: EdgeBuckets) -> Self {
        self.edge_buckets = edge_buckets;
        self
    }

    /// Sets the maximum mutated input length in bytes.
    pub fn max_len(mut self, max_len: usize) -> Self {
        self.max_len = max_len.max(1);
        self
    }

    /// Sets the per-input live heap budget in bytes (`0` disables the guard).
    pub fn heap_limit_bytes(mut self, bytes: usize) -> Self {
        self.heap_limit_bytes = bytes;
        self
    }

    /// Sets the maximum run duration (unless `CLADEFS_FUZZ_SECS` was explicitly set).
    pub fn max_duration(mut self, duration: Duration) -> Self {
        if env_u64("CLADEFS_FUZZ_SECS").is_none() {
            self.max_duration = duration;
        }
        self
    }

    /// Sets the maximum iteration count (unless `CLADEFS_FUZZ_ITERS` was explicitly set).
    pub fn max_iters(mut self, iters: Option<u64>) -> Self {
        if env_u64("CLADEFS_FUZZ_ITERS").is_none() {
            self.max_iters = iters;
        }
        self
    }

    /// Sets the longest one input may run (unless `CLADEFS_FUZZ_INPUT_SECS` was explicitly set).
    pub fn input_timeout(mut self, timeout: Duration) -> Self {
        if env_u64("CLADEFS_FUZZ_INPUT_SECS").is_none() {
            self.input_timeout = timeout;
        }
        self
    }

    /// Adds an inline seed input.
    pub fn seed_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.seeds.push(bytes.into());
        self
    }

    /// Adds multiple inline seed inputs.
    pub fn seeds(mut self, seeds: impl IntoIterator<Item = Vec<u8>>) -> Self {
        self.seeds.extend(seeds);
        self
    }

    /// Adds a seed directory (recursively loaded; automatically prefers `.bin` files when sibling
    /// `.txt` files exist, matching `formats/<family>/` golden corpora).
    pub fn seed_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.seed_dirs.push(dir.into());
        self
    }

    /// Adds static dictionary tokens (magic headers, protocol constants) to guide mutation.
    pub fn dictionary(mut self, tokens: impl IntoIterator<Item = Vec<u8>>) -> Self {
        self.dictionary.extend(tokens);
        self
    }
}

/// Summary metrics from a completed fuzzing run.
#[derive(Clone, Debug)]
pub struct FuzzStats {
    pub executions: u64,
    pub seeds_loaded: usize,
    pub corpus_size: usize,
    pub total_edges: usize,
    pub covered_edges: usize,
    pub covered_features: usize,
    pub cmplog_solved: u64,
    /// Distinct state tuples the run's executions reached ([`crate::state`]), guided or not.
    pub state_features: usize,
    /// Mutated inputs the corpus kept for a new state tuple alone, no new edge or feature with it.
    pub state_finds: u64,
    /// Mutated inputs admitted via a continuous numeric guidance (`MaxFrontier`) watermark.
    pub max_finds: u64,
    /// Antithesis `sometimes!` reachability sites passed vs total reached.
    pub sometimes_passed: usize,
    pub sometimes_total: usize,
    pub elapsed: Duration,
    pub sancov: bool,
}

impl FuzzStats {
    pub fn execs_per_sec(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs <= 0.0 { 0.0 } else { self.executions as f64 / secs }
    }
}

/// Runs coverage-guided fuzzing on `target` with `config`.
pub fn run<F>(config: FuzzConfig, mut target: F) -> FuzzStats
where
    F: FnMut(&[u8]),
{
    drive(config, |input, _| target(input), |_, _| {})
}

/// Runs coverage-guided fuzzing on `target` with a post-mutation `fixup` callback.
///
/// `fixup(buf, rng)` is called after mutation (typically ~50% of the time inside the fixup itself)
/// so checksummed/CRC-guarded formats can repair their checksums after structural byte mutations
/// while still exercising corrupted checksums on the remaining iterations.
pub fn run_with_fixup<F, M>(config: FuzzConfig, mut target: F, fixup: M) -> FuzzStats
where
    F: FnMut(&[u8]),
    M: FnMut(&mut Vec<u8>, &mut Rng),
{
    drive(config, |input, _| target(input), fixup)
}

/// Runs fuzzing guided by the abstract states `target` reports beside its edges: each execution
/// observes into the [`StateTrace`] it is given the state tuples it reached, and an input reaching
/// one no earlier input did is kept, as one reaching a new edge is ([`crate::state`]). Without
/// SanCov, the state tuples alone guide the run.
pub fn run_stateful<F>(config: FuzzConfig, target: F) -> FuzzStats
where
    F: FnMut(&[u8], &mut StateTrace),
{
    drive(config, target, |_, _| {})
}

/// One input the corpus keeps, with the state tuples its execution reached, the earliest step
/// index where it discovered something novel (for prefix-preserving tail branching), and
/// Falsum-style pick/win counters for pick-decayed rarity scheduling.
struct Entry {
    input: Vec<u8>,
    states: Vec<u64>,
    discovery_step: Option<usize>,
    exec_us: u64,
    picks: u32,
    wins: f64,
}

/// What one execution reached that no execution before it did.
struct Found {
    edges: usize,
    features: usize,
    states: usize,
    /// Continuous numeric guidance (`MaxFrontier`) improvements admitted by this run.
    max_admitted: Vec<(u64, u64, usize)>,
    /// First-time `sometimes!` pass step, if any.
    sometimes_step: Option<usize>,
    /// Earliest op step among novel states / watermarks / `sometimes!` passes.
    discovery_step: Option<usize>,
    /// The execution's distinct state tuples, new or not.
    state_set: Vec<u64>,
}

impl Found {
    /// Whether the execution reached anything new that guides the run.
    ///
    /// For raw byte targets (`!structured`), any new SanCov edge or feature admits. For
    /// structured simulation schedules (`structured`), protocol states, explicit probes,
    /// `MaxFrontier` watermarks, and `sometimes!` milestones always admit, while pure SanCov-only
    /// finds require a meaningful edge jump (`>= 8` edges once the initial frontier is seeded) so
    /// single incidental async-runtime edges don't bloat the corpus with slow schedules.
    fn admits(&self, guided: bool, structured: bool, corpus_len: usize) -> bool {
        if guided
            && (self.states > 0 || !self.max_admitted.is_empty() || self.sometimes_step.is_some())
        {
            return true;
        }
        if structured && guided {
            self.edges >= 24 || (corpus_len < 32 && self.edges > 0)
        } else {
            self.edges > 0 || self.features > 0
        }
    }
}

/// The run's feedback: SanCov's edges, discrete state tuples, `MaxFrontier` numeric guidance
/// skylines, and Antithesis `sometimes!` reachability tracker.
struct Feedback {
    coverage: CoverageMap,
    states: StateMap,
    max_frontier: BTreeMap<u64, MaxFrontier>,
    sometimes: SometimesTracker,
    /// [`FuzzConfig::state_feedback`]: whether new state/guidance tuples guide the run.
    guided: bool,
    trace: StateTrace,
}

impl Feedback {
    fn new(config: &FuzzConfig) -> Self {
        Self {
            coverage: CoverageMap::with_edge_buckets(config.edge_buckets),
            states: StateMap::new(config.max_state_features),
            max_frontier: BTreeMap::new(),
            sometimes: SometimesTracker::default(),
            guided: config.state_feedback,
            trace: StateTrace::default(),
        }
    }

    /// Runs `target` on `input`, with CmpLog recording when `cmplog`, and reads what it reached.
    fn exec<F>(
        &mut self,
        config: &FuzzConfig,
        target: &mut F,
        input: &[u8],
        cmplog: bool,
    ) -> (Found, Vec<CmpEntry>)
    where
        F: FnMut(&[u8], &mut StateTrace),
    {
        self.trace.reset();
        let cmp_guard = cmplog.then(CmpLogGuard::start);
        let result = run_one(config, target, input, &mut self.trace);
        let cmps = cmp_guard.map(CmpLogGuard::finish).unwrap_or_default();
        if let Err(payload) = result {
            self.coverage.clear_live_counters();
            handle_crash(config, target, input, payload);
        }
        let (edges, features) = self.coverage.harvest();
        let harvested = self.states.harvest(&mut self.trace);
        let sometimes_step = self.sometimes.record(&harvested.sometimes);

        let mut max_admitted = Vec::new();
        let mut earliest_max_step: Option<usize> = None;
        for (key, value, step) in harvested.max_values {
            let mf = self.max_frontier.entry(key).or_default();
            let (admits, strict) = mf.classifies(value, step);
            if !strict && value == mf.best_value() {
                mf.runs_at_best = mf.runs_at_best.saturating_add(1);
            }
            if admits {
                max_admitted.push((key, value, step));
                earliest_max_step = Some(earliest_max_step.map_or(step, |cur| cur.min(step)));
            }
        }

        let discovery_step = [harvested.earliest_new_step, earliest_max_step, sometimes_step]
            .into_iter()
            .flatten()
            .min();

        (
            Found {
                edges,
                features,
                states: harvested.new_states,
                max_admitted,
                sometimes_step,
                discovery_step,
                state_set: harvested.state_set,
            },
            cmps,
        )
    }

    fn record_max_entry(
        &mut self,
        admitted: &[(u64, u64, usize)],
        entry_idx: usize,
        is_seed: bool,
    ) {
        for &(key, value, step) in admitted {
            self.max_frontier.entry(key).or_default().insert(value, entry_idx, step, is_seed);
        }
    }
}

fn drive<F, M>(config: FuzzConfig, mut target: F, fixup: M) -> FuzzStats
where
    F: FnMut(&[u8], &mut StateTrace),
    M: FnMut(&mut Vec<u8>, &mut Rng),
{
    // Every input's run bounded, a replayed one's too.
    let _watchdog =
        Watchdog::start(&config.name, config.input_timeout, config.artifact_dir.clone());

    // Direct single-input replay mode for reproducing crashes from CI/local logs.
    if let Some(replay) = load_replay_input() {
        eprintln!(
            "fuzz[{}]: replaying {} bytes from CLADEFS_FUZZ_REPLAY_*",
            config.name,
            replay.len()
        );
        let mut trace = StateTrace::default();
        if let Err(panic) = run_one(&config, &mut target, &replay, &mut trace) {
            std::panic::resume_unwind(panic);
        }
        let harvested = StateMap::new(config.max_state_features).harvest(&mut trace);
        let mut st = SometimesTracker::default();
        // Replay mode reports summary counts only; first-pass step is unused (not an error).
        let _ = st.record(&harvested.sometimes);
        let (sometimes_passed, sometimes_total) = st.summary();
        return FuzzStats {
            executions: 1,
            seeds_loaded: 1,
            corpus_size: 1,
            total_edges: 0,
            covered_edges: 0,
            covered_features: 0,
            cmplog_solved: 0,
            state_features: harvested.new_states,
            state_finds: 0,
            max_finds: 0,
            sometimes_passed,
            sometimes_total,
            elapsed: Duration::ZERO,
            sancov: sancov_active(),
        };
    }

    explore(config, target, fixup)
}

/// The fuzzing loop proper, past [`drive`]'s replay of one input named by the environment.
fn explore<F, M>(config: FuzzConfig, mut target: F, mut fixup: M) -> FuzzStats
where
    F: FnMut(&[u8], &mut StateTrace),
    M: FnMut(&mut Vec<u8>, &mut Rng),
{
    // A corpus that can't be kept fails the run here, not each save after it unseen (as a Bazel
    // sandbox's read-only file system would have it): the next night would start from nothing.
    if let Some(dir) = &config.corpus_dir
        && let Err(err) = std::fs::create_dir_all(dir)
    {
        panic!("fuzz[{}]: corpus directory {}: {err}", config.name, dir.display());
    }

    let started = Instant::now();
    let mut rng = Rng::new(config.seed ^ fnv64(config.name.as_bytes()));
    let mut feedback = Feedback::new(&config);
    let active = feedback.coverage.total_edges() > 0;
    let is_structured = config.record_layout.is_some();
    let use_cmplog = active && !is_structured;
    let mut dict = Dictionary::new(1024);
    for tok in &config.dictionary {
        dict.push(tok.clone());
    }

    let mut initial_seeds = config.seeds.clone();
    for dir in &config.seed_dirs {
        load_seed_dir(dir, config.max_len, &mut initial_seeds);
    }
    if let Some(corpus_dir) = &config.corpus_dir {
        load_seed_dir(corpus_dir, config.max_len, &mut initial_seeds);
    }
    if initial_seeds.is_empty() {
        initial_seeds.push(Vec::new());
        initial_seeds.push(vec![0u8; 16]);
    }
    let seeds_loaded = initial_seeds.len();

    let mut corpus: Vec<Entry> = Vec::new();
    let mut seen_hashes: HashSet<u64> = HashSet::new();
    // Bounded FIFO queue for CmpLog input-to-state candidates so one newly discovered corpus item
    // cannot starve mutations or bury earlier seeds (LIFO starvation).
    const MAX_I2S_QUEUE: usize = 256;
    let i2s_per_find = 48;
    let i2s_per_seed = 32;
    let mut i2s_queue: VecDeque<Vec<u8>> = VecDeque::with_capacity(MAX_I2S_QUEUE);
    let push_i2s = |queue: &mut VecDeque<Vec<u8>>, cands: Vec<Vec<u8>>| {
        for cand in cands {
            if queue.len() >= MAX_I2S_QUEUE {
                queue.pop_front();
            }
            queue.push_back(cand);
        }
    };
    let mut op_stats = RecordOpStats::default();
    let mut executions = 0u64;
    let mut cmplog_solved = 0u64;
    let mut state_finds = 0u64;
    let mut max_finds = 0u64;

    // Seed phase: replay every seed, measure initial coverage, and trace CmpLog on raw targets.
    for mut seed in initial_seeds {
        if seed.len() > config.max_len {
            seed.truncate(config.max_len);
        }
        let hash = fnv64(&seed);
        if !seen_hashes.insert(hash) {
            continue;
        }
        let exec_start = Instant::now();
        let (found, cmps) = feedback.exec(&config, &mut target, &seed, use_cmplog);
        let exec_us = exec_start.elapsed().as_micros() as u64;
        executions += 1;
        if use_cmplog {
            dict.absorb_cmplog(&cmps);
            let cands = generate_i2s_candidates(&seed, &cmps, i2s_per_seed);
            push_i2s(&mut i2s_queue, cands);
        }
        if !active
            || found.admits(feedback.guided, is_structured, corpus.len())
            || corpus.is_empty()
        {
            let entry_idx = corpus.len();
            feedback.record_max_entry(&found.max_admitted, entry_idx, true);
            corpus.push(Entry {
                input: seed,
                states: found.state_set,
                discovery_step: found.discovery_step,
                exec_us,
                picks: 0,
                wins: 0.0,
            });
        }
    }
    let seed_runs = executions.max(1);

    // Main evolutionary fuzzing loop.
    let mut candidate = Vec::with_capacity(config.max_len.min(4096));
    let mut last_new_at = executions;

    loop {
        if let Some(limit) = config.max_iters
            && executions >= limit
        {
            break;
        }
        if started.elapsed() >= config.max_duration {
            break;
        }

        // Interleave CmpLog i2s candidates (25% on raw byte parsers) with frontier mutations.
        let mut chosen_parent: Option<usize> = None;
        let mut chosen_max_key: Option<u64> = None;
        let mut chosen_record_op: Option<RecordMutOp> = None;

        let from_i2s = if !i2s_queue.is_empty()
            && rng.below(4) == 0
            && let Some(cand) = i2s_queue.pop_front()
        {
            candidate = cand;
            true
        } else {
            let sel =
                select_frontier_parent(&mut corpus, &mut feedback, executions, seed_runs, &mut rng);
            let base_idx = sel.entry;
            chosen_parent = Some(base_idx);
            chosen_max_key = sel.max_key;
            candidate.clear();
            candidate.extend_from_slice(&corpus[base_idx].input);
            let other = if corpus.len() > 1 {
                Some(corpus[rng.below(corpus.len())].input.as_slice())
            } else {
                None
            };
            if let Some(layout) = config.record_layout {
                // Antithesis/Falsum prefix-preserving tail branching:
                // - On short cold-start tapes (<= 8 ops) or mid-tape discoveries (`k + 1 < n`),
                //   lock `0..=k` so multi-step chains grow 1 -> 2 -> 3 -> 4 -> 5 cleanly.
                // - On already-long tapes where discovery occurred at the end, lock an interior
                //   prefix so faults/ops can still be inserted before the final step.
                let num_records =
                    candidate.len().saturating_sub(layout.header_bytes) / layout.record_bytes;
                let lock_prefix = match sel.branch_step {
                    Some(k) if rng.below(10) < 4 => {
                        if k + 1 < num_records || num_records <= 8 {
                            k.saturating_add(1)
                        } else if num_records > 1 {
                            1 + rng.below(num_records - 1)
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                let has_dict = dict.has_exact_len(layout.record_bytes);
                let op = op_stats.pick(lock_prefix > 0, has_dict, &mut rng);
                chosen_record_op = Some(op);
                mutate_records_guided(
                    &mut candidate,
                    other,
                    &dict,
                    layout.header_bytes,
                    layout.record_bytes,
                    config.max_len,
                    lock_prefix,
                    op,
                    &mut rng,
                );
            } else {
                mutate(&mut candidate, other, &dict, config.max_len, &mut rng);
            }
            fixup(&mut candidate, &mut rng);
            false
        };

        let exec_start = Instant::now();
        let (found, _) = feedback.exec(&config, &mut target, &candidate, false);
        let exec_us = exec_start.elapsed().as_micros() as u64;
        executions += 1;

        let won = found.admits(feedback.guided, is_structured, corpus.len());
        if let Some(op) = chosen_record_op {
            op_stats.record(op, won);
        }

        if won {
            if from_i2s {
                cmplog_solved += 1;
            }
            if let Some(parent_idx) = chosen_parent {
                corpus[parent_idx].wins += 1.0;
            }
            if let Some(max_key) = chosen_max_key
                && let Some(mf) = feedback.max_frontier.get_mut(&max_key)
            {
                mf.wins += 1.0;
            }
            last_new_at = executions;
            let hash = fnv64(&candidate);
            if seen_hashes.insert(hash) {
                if found.edges == 0 && found.features == 0 {
                    if !found.max_admitted.is_empty() && found.states == 0 {
                        max_finds += 1;
                    } else {
                        state_finds += 1;
                    }
                }
                let saved = candidate.clone();
                if use_cmplog {
                    let (_, cmps) = feedback.exec(&config, &mut target, &saved, true);
                    executions += 1;
                    dict.absorb_cmplog(&cmps);
                    let cands = generate_i2s_candidates(&saved, &cmps, i2s_per_find);
                    push_i2s(&mut i2s_queue, cands);
                }

                if let Some(corpus_dir) = &config.corpus_dir {
                    report_unsaved(save_artifact(corpus_dir, "corpus", hash, &saved));
                }
                let entry_idx = corpus.len();
                feedback.record_max_entry(&found.max_admitted, entry_idx, false);
                corpus.push(Entry {
                    input: saved,
                    states: found.state_set,
                    discovery_step: found.discovery_step,
                    exec_us,
                    picks: 0,
                    wins: 0.0,
                });
            }
        } else if use_cmplog && i2s_queue.is_empty() && executions - last_new_at >= 256 {
            // Periodically re-trace a random corpus item with CmpLog if exploration stalls.
            last_new_at = executions;
            let idx = rng.below(corpus.len());
            let sample = corpus[idx].input.clone();
            let (_, cmps) = feedback.exec(&config, &mut target, &sample, true);
            executions += 1;
            dict.absorb_cmplog(&cmps);
            let cands = generate_i2s_candidates(&sample, &cmps, i2s_per_find);
            push_i2s(&mut i2s_queue, cands);
        }
    }

    let (sometimes_passed, sometimes_total) = feedback.sometimes.summary();
    let stats = FuzzStats {
        executions,
        seeds_loaded,
        corpus_size: corpus.len(),
        total_edges: feedback.coverage.total_edges(),
        covered_edges: feedback.coverage.covered_edges(),
        covered_features: feedback.coverage.covered_features(),
        cmplog_solved,
        state_features: feedback.states.len(),
        state_finds,
        max_finds,
        sometimes_passed,
        sometimes_total,
        elapsed: started.elapsed(),
        sancov: active,
    };

    eprintln!(
        "fuzz[{}]: mode={} execs={} ({:.0}/s) seeds={} corpus={} edges={}/{} features={} cmplog_hits={} states={} state_finds={} max_finds={} sometimes={}/{} elapsed={:.2}s",
        config.name,
        if !stats.sancov {
            "smoke"
        } else if use_cmplog {
            "sancov+cmplog"
        } else {
            "sancov"
        },
        stats.executions,
        stats.execs_per_sec(),
        stats.seeds_loaded,
        stats.corpus_size,
        stats.covered_edges,
        stats.total_edges,
        stats.covered_features,
        stats.cmplog_solved,
        stats.state_features,
        stats.state_finds,
        stats.max_finds,
        stats.sometimes_passed,
        stats.sometimes_total,
        stats.elapsed.as_secs_f64(),
    );

    stats
}

struct SelectedParent {
    entry: usize,
    branch_step: Option<usize>,
    max_key: Option<u64>,
}

/// Three-tier frontier parent selector (adapted from Falsum's `pick_target`):
/// 1. Continuous numeric guidance (`MaxFrontier` Pareto skyline) ~30% when non-trivial peaks exist.
/// 2. Pick-decayed rarity over discrete `StateMap` states (`rarity * (1 + wins) / (1 + picks)^2`)
///    ~45% when state feedback is active.
/// 3. Recency / uniform fallback so no basin is ever starved.
fn select_frontier_parent(
    corpus: &mut [Entry],
    feedback: &mut Feedback,
    completed: u64,
    seed_runs: u64,
    rng: &mut Rng,
) -> SelectedParent {
    if corpus.len() <= 1 {
        if let Some(e) = corpus.first_mut() {
            e.picks = e.picks.saturating_add(1);
            return SelectedParent { entry: 0, branch_step: e.discovery_step, max_key: None };
        }
        return SelectedParent { entry: 0, branch_step: None, max_key: None };
    }

    // Tier 1: MaxFrontier numeric guidance Pareto skyline.
    let has_max = feedback.guided
        && feedback
            .max_frontier
            .values()
            .any(|mf| !mf.skyline.is_empty() && !mf.is_trivial_counter(seed_runs));
    if has_max && rng.below(10) < 3 {
        let mut probe_weights: Vec<(u64, f64)> = Vec::new();
        for (&key, mf) in &feedback.max_frontier {
            if mf.skyline.is_empty() {
                continue;
            }
            let noise = if mf.is_trivial_counter(seed_runs) { 0.05 } else { 1.0 };
            let rarity = (completed as f64 + 1.0) / (mf.runs_at_best as f64 + 0.5);
            let min_picks = mf.skyline.iter().map(|p| p.picks).min().unwrap_or(0) as f64;
            let decay = (1.0 + min_picks) * (1.0 + min_picks);
            let w = rarity * noise * (1.0 + mf.wins) * (1.0 + mf.wins) / decay;
            probe_weights.push((key, w));
        }
        if !probe_weights.is_empty() {
            let total: f64 = probe_weights.iter().map(|(_, w)| w).sum();
            let mut at = (rng.next_u64() as f64 / u64::MAX as f64) * total;
            let mut chosen_key = probe_weights[probe_weights.len() - 1].0;
            for &(k, w) in &probe_weights {
                chosen_key = k;
                if at < w {
                    break;
                }
                at -= w;
            }
            if let Some(mf) = feedback.max_frontier.get_mut(&chosen_key)
                && !mf.skyline.is_empty()
            {
                let best = mf.best_value().max(1) as f64;
                let mut pt_total = 0.0f64;
                let mut pt_weights = Vec::with_capacity(mf.skyline.len());
                for (i, pt) in mf.skyline.iter().enumerate() {
                    let progress = ((pt.value as f64 + 1.0) / (best + 1.0)).powi(2);
                    let decay = (1.0 + f64::from(pt.picks)).powi(2);
                    let w = progress / decay;
                    pt_weights.push((i, w));
                    pt_total += w;
                }
                let mut at_pt = (rng.next_u64() as f64 / u64::MAX as f64) * pt_total;
                let mut chosen_pt = pt_weights[pt_weights.len() - 1].0;
                for &(i, w) in &pt_weights {
                    chosen_pt = i;
                    if at_pt < w {
                        break;
                    }
                    at_pt -= w;
                }
                let pt = &mut mf.skyline[chosen_pt];
                pt.picks = pt.picks.saturating_add(1);
                let idx = pt.entry.min(corpus.len() - 1);
                let step = pt.at_step;
                corpus[idx].picks = corpus[idx].picks.saturating_add(1);
                return SelectedParent {
                    entry: idx,
                    branch_step: Some(step),
                    max_key: Some(chosen_key),
                };
            }
        }
    }

    // Tier 2: Pick-decayed rarity over StateMap states (45% of iterations).
    if feedback.guided
        && feedback.states.len() > 0
        && rng.below(20) < 9
        && let Some(idx) = weighted_rare_entry(corpus, &feedback.states, completed, rng)
    {
        corpus[idx].picks = corpus[idx].picks.saturating_add(1);
        return SelectedParent {
            entry: idx,
            branch_step: corpus[idx].discovery_step,
            max_key: None,
        };
    }

    // Tier 3: Recency + uniform fallback with 2-way speed tournament (75% favors faster entry so
    // a single slow LargeExtent/GCS tape doesn't hijack wall-clock throughput).
    let pick_one = |rng: &mut Rng| {
        if rng.bool() {
            let recent_start = corpus.len() / 2;
            recent_start + rng.below(corpus.len() - recent_start)
        } else {
            rng.below(corpus.len())
        }
    };
    let a = pick_one(rng);
    let b = pick_one(rng);
    let idx = if rng.below(4) != 0 && corpus[b].exec_us < corpus[a].exec_us { b } else { a };
    corpus[idx].picks = corpus[idx].picks.saturating_add(1);
    SelectedParent { entry: idx, branch_step: corpus[idx].discovery_step, max_key: None }
}

/// Falsum-style pick-decayed rarity selection with AFL++-style execution-time attenuation:
/// rare state tuples that haven't been forked heavily yet dominate selection, then decay smoothly
/// as `(1 + picks)^2`, while fast frontier entries earn proportionally more wall-clock energy
/// (capped at 8x attenuation so slow `LargeExtent`/`GCS` entries are never starved).
fn weighted_rare_entry(
    corpus: &[Entry],
    states: &StateMap,
    completed: u64,
    rng: &mut Rng,
) -> Option<usize> {
    let mut total = 0.0f64;
    let mut weights: Vec<(usize, f64)> = Vec::with_capacity(corpus.len());
    for (idx, entry) in corpus.iter().enumerate() {
        let Some(min_hits) = states.rarity(&entry.states) else { continue };
        let rarity = (completed as f64 + 1.0) / (f64::from(min_hits) + 0.5);
        let decay = (1.0 + f64::from(entry.picks)).powi(2);
        let len_factor = 1.0 / (1.0 + (entry.input.len() as f64) / 120.0);
        let time_penalty = (1.0 + (entry.exec_us as f64) / 8_000.0).min(8.0);
        let w = rarity * (1.0 + entry.wins) * len_factor / (decay * time_penalty);
        weights.push((idx, w));
        total += w;
    }
    if weights.is_empty() || total <= 0.0 {
        return None;
    }
    let mut at = (rng.next_u64() as f64 / u64::MAX as f64) * total;
    let mut chosen = weights[weights.len() - 1].0;
    for &(idx, w) in &weights {
        chosen = idx;
        if at < w {
            break;
        }
        at -= w;
    }
    Some(chosen)
}

/// Runs `target` on `input` once, under the input's heap budget, and catches its panic: entered as
/// [`Running`] for the watchdog's bound, and for a report that ends the process to name the input.
fn run_one<F>(
    config: &FuzzConfig,
    target: &mut F,
    input: &[u8],
    trace: &mut StateTrace,
) -> std::thread::Result<()>
where
    F: FnMut(&[u8], &mut StateTrace),
{
    let _running = Running::enter(input);
    let _heap = HeapGuard::enter(config.heap_limit_bytes);
    catch_unwind(AssertUnwindSafe(|| target(input, trace)))
}

fn handle_crash<F>(
    config: &FuzzConfig,
    target: &mut F,
    failing: &[u8],
    original_panic: Box<dyn std::any::Any + Send>,
) -> !
where
    F: FnMut(&[u8], &mut StateTrace),
{
    let minimized = minimize_crash(config, target, failing);
    let hash = fnv64(&minimized);
    let hex = encode_hex(&minimized);
    if let Some(dir) = &config.artifact_dir {
        report_unsaved(save_artifact(dir, "crash", hash, &minimized));
    }
    let msg = panic_message(original_panic);
    eprintln!(
        "\n=== FUZZ CRASH in `{}` ===\n\
         panic: {msg}\n\
         original_len={} minimized_len={}\n\
         hex: {hex}\n\
         replay: {} bazel test //...\n",
        config.name,
        failing.len(),
        minimized.len(),
        replay_env(&hex),
    );
    panic!(
        "fuzz target `{}` crashed on {} bytes (hex: {hex}): {msg}",
        config.name,
        minimized.len()
    );
}

/// The environment that replays the input of `hex`. An empty `CLADEFS_FUZZ_REPLAY_HEX` reads as
/// unset ([`load_replay_input`]), so an empty input replays from an empty file.
fn replay_env(hex: &str) -> String {
    if hex.is_empty() {
        "CLADEFS_FUZZ_REPLAY_FILE=/dev/null".to_owned()
    } else {
        format!("CLADEFS_FUZZ_REPLAY_HEX={hex}")
    }
}

fn minimize_crash<F>(config: &FuzzConfig, target: &mut F, failing: &[u8]) -> Vec<u8>
where
    F: FnMut(&[u8], &mut StateTrace),
{
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut best = failing.to_vec();

    // Phase 0 (structured tapes): remove whole op records while preserving record alignment.
    if let Some(RecordLayout { header_bytes, record_bytes }) = config.record_layout
        && record_bytes > 0
        && best.len() > header_bytes
    {
        let mut idx = 0usize;
        while Instant::now() < deadline {
            let count = (best.len().saturating_sub(header_bytes)) / record_bytes;
            if idx >= count || count == 0 {
                break;
            }
            let start = header_bytes + idx * record_bytes;
            let end = start + record_bytes;
            let mut trial = Vec::with_capacity(best.len() - record_bytes);
            trial.extend_from_slice(&best[..start]);
            trial.extend_from_slice(&best[end..]);
            if panics(config, target, &trial) {
                best = trial;
                continue;
            }
            idx += 1;
        }
    }

    // Phase 1: binary-search chunk deletion.
    let mut chunk = (best.len() / 2).max(1);
    while best.len() > 1 && Instant::now() < deadline {
        let mut improved = false;
        let mut i = 0;
        while i < best.len() && Instant::now() < deadline {
            let end = (i + chunk).min(best.len());
            let mut trial = Vec::with_capacity(best.len() - (end - i));
            trial.extend_from_slice(&best[..i]);
            trial.extend_from_slice(&best[end..]);
            if panics(config, target, &trial) {
                best = trial;
                improved = true;
                continue;
            }
            i += chunk;
        }
        if !improved {
            if chunk == 1 {
                break;
            }
            chunk /= 2;
        }
    }

    // Phase 2: zero non-essential bytes for cleaner reproducers.
    for i in 0..best.len() {
        if Instant::now() >= deadline {
            break;
        }
        if best[i] == 0 {
            continue;
        }
        let saved = best[i];
        best[i] = 0;
        if !panics(config, target, &best) {
            best[i] = saved;
        }
    }
    best
}

fn panics<F>(config: &FuzzConfig, target: &mut F, input: &[u8]) -> bool
where
    F: FnMut(&[u8], &mut StateTrace),
{
    run_one(config, target, input, &mut StateTrace::default()).is_err()
}

/// A panic's message. The payload is taken as the `Box` `catch_unwind`
/// returns: a `&Box` would coerce to a `&dyn Any` of the box itself, which
/// no message is.
fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(s) => *s,
        Err(payload) => match payload.downcast::<&str>() {
            Ok(s) => (*s).to_owned(),
            // A payload of another type (`panic_any`) has no message to say.
            Err(_) => "non-string panic payload".to_owned(),
        },
    }
}

fn load_seed_dir(dir: &Path, max_len: usize, out: &mut Vec<Vec<u8>>) {
    let mut dirs = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    while let Some(cur) = dirs.pop() {
        // Missing optional corpus directories are simply skipped so fresh runs start cleanly.
        let Ok(entries) = std::fs::read_dir(&cur) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    for path in files {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else { continue };
        if matches!(name, "BUILD.bazel" | "README.md" | "fingerprint") {
            continue;
        }
        // In `formats/<family>/<ver>/`, every `.bin` golden case has a human-readable `.txt`
        // companion; load the binary payload directly to avoid diluting the seed corpus.
        if path.extension().and_then(|s| s.to_str()) == Some("txt")
            && path.with_extension("bin").is_file()
        {
            continue;
        }
        // Unreadable files inside an optional seed directory are skipped without aborting fuzzing.
        if let Ok(mut bytes) = std::fs::read(&path) {
            if bytes.len() > max_len {
                bytes.truncate(max_len);
            }
            out.push(bytes);
        }
    }
}

/// The directory a harness named `name` keeps its corpus in: its name, each character a path
/// may not hold as it is (`::`'s colons) an underscore.
pub fn corpus_name(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') { c } else { '_' })
        .collect()
}

/// Saves `bytes` in `dir` as `<prefix>-<hash>.bin`, or says why it couldn't, for its caller to say
/// as it may: a report ending the process can't take stderr's lock, which `eprintln!` does.
pub(crate) fn save_artifact(
    dir: &Path,
    prefix: &str,
    hash: u64,
    bytes: &[u8],
) -> Result<(), String> {
    let path = dir.join(format!("{prefix}-{hash:016x}.bin"));
    std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&path, bytes))
        .map_err(|err| format!("fuzz_engine: failed to write {}: {err}", path.display()))
}

/// Says that an artifact went unsaved: saving one is best-effort, and mustn't mask what it records.
fn report_unsaved(saved: Result<(), String>) {
    if let Err(unsaved) = saved {
        eprintln!("{unsaved}");
    }
}

fn load_replay_input() -> Option<Vec<u8>> {
    if let Ok(hex) = std::env::var("CLADEFS_FUZZ_REPLAY_HEX")
        && !hex.is_empty()
    {
        return Some(decode_hex(&hex).expect("valid CLADEFS_FUZZ_REPLAY_HEX"));
    }
    if let Ok(path) = std::env::var("CLADEFS_FUZZ_REPLAY_FILE")
        && !path.is_empty()
    {
        return Some(std::fs::read(&path).expect("readable CLADEFS_FUZZ_REPLAY_FILE"));
    }
    None
}

fn env_u64(key: &str) -> Option<u64> {
    // Ignore unset or non-numeric env vars so defaults apply cleanly.
    std::env::var(key).ok()?.trim().parse::<u64>().ok()
}

pub(crate) fn fnv64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".to_owned());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: {b:#x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_i2s_solves_magic_header() {
        let sample = b"cladefs\x00\xff";
        let hex = encode_hex(sample);
        assert_eq!(decode_hex(&hex).unwrap(), sample);

        let cmps = [crate::sancov::CmpEntry {
            lhs: u32::from_le_bytes(*b"AAAA") as u64,
            rhs: u32::from_le_bytes(*b"CLDF") as u64,
            size: 4,
        }];
        let cands = generate_i2s_candidates(b"xxAAAAyy", &cmps, 8);
        assert!(cands.iter().any(|c| c == b"xxCLDFyy"));
    }

    #[test]
    fn crash_minimizer_shrinks_reproducer() {
        let cfg = FuzzConfig::new("min_test").heap_limit_bytes(0);
        let input = b"prefix-noise-BOOM-suffix-noise".to_vec();
        let mut target = |b: &[u8], _: &mut StateTrace| {
            if b.windows(4).any(|w| w == b"BOOM") {
                panic!("found boom");
            }
        };
        let shrunk = minimize_crash(&cfg, &mut target, &input);
        assert_eq!(shrunk, b"BOOM");
    }

    /// State novelty alone guides a run: with no edge feedback to tell a near miss from a far one
    /// (no SanCov), a lock that opens a byte at a time is opened when each byte's opening is a
    /// state the target reports, and is not, in the same budget, when the states go unread. The
    /// inputs that opened each byte are what the corpus kept and worked from.
    #[test]
    fn state_novelty_alone_opens_a_lock_byte_by_byte() {
        const KEY: [u8; 4] = [0x7f, 0x80, 0x10, 0xff];
        let open = |state_feedback: bool| {
            let mut cfg = FuzzConfig::new("state_lock")
                .max_len(KEY.len())
                .heap_limit_bytes(0)
                .max_duration(Duration::from_secs(600))
                .max_iters(Some(50_000))
                .seed_bytes(vec![0u8; KEY.len()]);
            cfg.corpus_dir = None;
            cfg.state_feedback = state_feedback;
            let mut opened = false;
            // The loop itself: `run_stateful` would replay a `CLADEFS_FUZZ_REPLAY_*` input instead.
            let target = |input: &[u8], trace: &mut StateTrace| {
                let depth = input.iter().zip(&KEY).take_while(|(a, b)| a == b).count();
                trace.observe(("depth", depth));
                opened |= depth == KEY.len();
            };
            let stats = explore(cfg, target, |_, _| {});
            (opened, stats)
        };

        let (opened, stats) = open(true);
        assert!(opened, "state feedback should open the lock: {stats:?}");
        assert!(stats.state_finds > 0, "the corpus should keep inputs for new states: {stats:?}");
        if !sancov_active() {
            // Under SanCov, the comparisons' edges and CmpLog open it either way.
            let (opened, stats) = open(false);
            assert!(!opened, "without state feedback the lock should hold: {stats:?}");
            assert_eq!(stats.state_finds, 0, "{stats:?}");
        }
    }

    /// A crash's report carries its panic's message, a literal's or a
    /// formatted one's (an `assert_eq!`'s), so that a log names the failure.
    #[test]
    fn crash_report_carries_the_panic_message() {
        let cfg = FuzzConfig::new("message_test").heap_limit_bytes(0);
        let mut target = |b: &[u8], _: &mut StateTrace| match b {
            b"lit" => panic!("a literal"),
            _ => assert_eq!(b.len(), 1),
        };
        for (input, expected) in [(&b"lit"[..], "a literal"), (b"fmt", "left: 3")] {
            let original =
                catch_unwind(AssertUnwindSafe(|| target(input, &mut StateTrace::default())))
                    .unwrap_err();
            let report =
                catch_unwind(AssertUnwindSafe(|| handle_crash(&cfg, &mut target, input, original)))
                    .unwrap_err();
            let report = panic_message(report);
            assert!(report.contains(expected), "{report}");
        }
    }

    /// Numeric guidance (`observe_max` Pareto skyline) + prefix-preserving tail branching +
    /// record dictionary solves a multi-step ordered protocol chain from a 1-record cold start.
    #[test]
    fn max_frontier_and_prefix_branching_solve_cold_start_chain() {
        // 4-step ordered protocol chain (4-byte header + 4-byte records):
        // Step 0 (seed): 0x01 (init)
        // Step 1: 0x02 (accumulate dirty: increments score 1..=3)
        // Step 2: 0x03 (trigger fault after score >= 2)
        // Step 3: 0x04 (recover while fault active -> goal!)
        let seed = vec![0, 0, 0, 0, 0x01, 0, 0, 0];
        let dict = vec![
            vec![0x02, 0, 0, 0],
            vec![0x03, 0, 0, 0],
            vec![0x04, 0, 0, 0],
            vec![0x05, 0, 0, 0],
            vec![0x06, 0, 0, 0],
        ];
        let mut cfg = FuzzConfig::new("cold_chain")
            .max_len(4 + 12 * 4)
            .heap_limit_bytes(0)
            .max_duration(Duration::from_secs(60))
            .max_iters(Some(8_000))
            .record_layout(4, 4)
            .dictionary(dict)
            .seed_bytes(seed);
        cfg.corpus_dir = None;

        let mut solved = false;
        let target = |input: &[u8], trace: &mut StateTrace| {
            if input.len() < 8 {
                return;
            }
            let mut inited = false;
            let mut dirty = 0u64;
            let mut faulted = false;
            for (step, rec) in input[4..].chunks_exact(4).enumerate() {
                trace.set_step(step);
                match rec[0] {
                    0x01 => inited = true,
                    0x02 if inited => {
                        dirty = (dirty + 1).min(3);
                        trace.observe_max("dirty", dirty);
                    }
                    0x03 if inited && dirty >= 2 => {
                        faulted = true;
                        trace.observe_sometimes("fault_with_dirty", true);
                    }
                    0x04 if faulted && dirty >= 2 => {
                        solved = true;
                        trace.observe_sometimes("recovered_goal", true);
                    }
                    _ => {}
                }
            }
        };
        let stats = explore(cfg, target, |_, _| {});
        assert!(
            solved,
            "cold-start chain should be solved via MaxFrontier + prefix tail: {stats:?}"
        );
        assert!(stats.max_finds > 0, "expected MaxFrontier finds: {stats:?}");
        assert_eq!(stats.sometimes_passed, 2, "expected both sometimes goals hit: {stats:?}");
    }

    /// `EdgeBuckets::Presence` maps all non-zero SanCov edge hit counts into one bucket so
    /// loop-count jitter never inflates `covered_features` past `covered_edges`.
    #[test]
    fn presence_buckets_suppress_hit_count_bloat() {
        let mut cfg = FuzzConfig::new("presence_test")
            .max_len(16)
            .heap_limit_bytes(0)
            .max_duration(Duration::from_secs(10))
            .max_iters(Some(200))
            .edge_buckets(EdgeBuckets::Presence)
            .seed_bytes(vec![1u8; 4]);
        cfg.corpus_dir = None;

        let target = |input: &[u8], _trace: &mut StateTrace| {
            let n = input.first().copied().unwrap_or(1) as usize;
            let mut acc = 0u64;
            for i in 0..n {
                acc = acc.wrapping_add(std::hint::black_box(i as u64));
            }
            std::hint::black_box(acc);
        };
        let stats = explore(cfg, target, |_, _| {});
        assert_eq!(
            stats.covered_features, stats.covered_edges,
            "Presence mode must never inflate features past unique edges: {stats:?}"
        );
    }
}
