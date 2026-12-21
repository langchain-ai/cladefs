// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzzing loop, corpus management, seed loading, and crash minimization.

use std::collections::{HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::alloc::HeapGuard;
use crate::mutator::{Dictionary, Rng, generate_i2s_candidates, mutate, mutate_records};
use crate::running::{Running, Watchdog};
use crate::sancov::{CmpEntry, CmpLogGuard, CoverageMap, sancov_active};
use crate::state::{StateMap, StateTrace};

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
        }
    }

    /// Configures record-aligned schedule mutations and record-first crash minimization.
    pub fn record_layout(mut self, header_bytes: usize, record_bytes: usize) -> Self {
        self.record_layout =
            (record_bytes > 0).then_some(RecordLayout { header_bytes, record_bytes });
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

/// One input the corpus keeps, with the state tuples its execution reached (sorted).
struct Entry {
    input: Vec<u8>,
    states: Vec<u64>,
}

/// What one execution reached that no execution before it did.
struct Found {
    edges: usize,
    features: usize,
    states: usize,
    /// The execution's distinct state tuples, new or not.
    state_set: Vec<u64>,
}

impl Found {
    /// Whether the execution reached anything new that guides the run.
    fn anything(&self, guided: bool) -> bool {
        self.edges > 0 || self.features > 0 || (guided && self.states > 0)
    }
}

/// The run's feedback: SanCov's edges, and the state tuples its target reports.
struct Feedback {
    coverage: CoverageMap,
    states: StateMap,
    /// [`FuzzConfig::state_feedback`]: whether new state tuples guide the run.
    guided: bool,
    trace: StateTrace,
}

impl Feedback {
    fn new(config: &FuzzConfig) -> Self {
        Self {
            coverage: CoverageMap::new(),
            states: StateMap::new(config.max_state_features),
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
        let cmp_guard = cmplog.then(CmpLogGuard::start);
        let result = run_one(config, target, input, &mut self.trace);
        let cmps = cmp_guard.map(CmpLogGuard::finish).unwrap_or_default();
        if let Err(payload) = result {
            self.coverage.clear_live_counters();
            handle_crash(config, target, input, payload);
        }
        let (edges, features) = self.coverage.harvest();
        let (states, state_set) = self.states.harvest(&mut self.trace);
        (Found { edges, features, states, state_set }, cmps)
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
        let (state_features, _) = StateMap::new(config.max_state_features).harvest(&mut trace);
        return FuzzStats {
            executions: 1,
            seeds_loaded: 1,
            corpus_size: 1,
            total_edges: 0,
            covered_edges: 0,
            covered_features: 0,
            cmplog_solved: 0,
            state_features,
            state_finds: 0,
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
    // cannot starve structured/record mutations or bury earlier seeds (LIFO starvation).
    const MAX_I2S_QUEUE: usize = 256;
    let i2s_per_find = if config.record_layout.is_some() { 12 } else { 48 };
    let i2s_per_seed = if config.record_layout.is_some() { 8 } else { 32 };
    let mut i2s_queue: VecDeque<Vec<u8>> = VecDeque::with_capacity(MAX_I2S_QUEUE);
    let push_i2s = |queue: &mut VecDeque<Vec<u8>>, cands: Vec<Vec<u8>>| {
        for cand in cands {
            if queue.len() >= MAX_I2S_QUEUE {
                queue.pop_front();
            }
            queue.push_back(cand);
        }
    };
    let mut executions = 0u64;
    let mut cmplog_solved = 0u64;
    let mut state_finds = 0u64;

    // Seed phase: replay every seed, measure initial coverage, and trace CmpLog on each seed.
    for mut seed in initial_seeds {
        if seed.len() > config.max_len {
            seed.truncate(config.max_len);
        }
        let hash = fnv64(&seed);
        if !seen_hashes.insert(hash) {
            continue;
        }
        let (found, cmps) = feedback.exec(&config, &mut target, &seed, true);
        executions += 1;
        if active {
            dict.absorb_cmplog(&cmps);
            let cands = generate_i2s_candidates(&seed, &cmps, i2s_per_seed);
            push_i2s(&mut i2s_queue, cands);
        }
        if !active || found.anything(feedback.guided) || corpus.is_empty() {
            corpus.push(Entry { input: seed, states: found.state_set });
        }
    }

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

        // Interleave CmpLog i2s candidates (25% of iterations) with evolutionary/record mutations
        // (75%) so heavy-edge targets cannot starve `select_corpus_index` / `mutate_records`.
        let from_i2s = if !i2s_queue.is_empty()
            && rng.below(4) == 0
            && let Some(cand) = i2s_queue.pop_front()
        {
            candidate = cand;
            true
        } else {
            let rarity = feedback.guided.then_some(&feedback.states);
            let base_idx = select_corpus_index(&corpus, rarity, &mut rng);
            candidate.clear();
            candidate.extend_from_slice(&corpus[base_idx].input);
            let other = if corpus.len() > 1 {
                Some(corpus[rng.below(corpus.len())].input.as_slice())
            } else {
                None
            };
            if let Some(layout) = config.record_layout {
                mutate_records(
                    &mut candidate,
                    other,
                    &dict,
                    layout.header_bytes,
                    layout.record_bytes,
                    config.max_len,
                    &mut rng,
                );
            } else {
                mutate(&mut candidate, other, &dict, config.max_len, &mut rng);
            }
            fixup(&mut candidate, &mut rng);
            false
        };

        let (found, _) = feedback.exec(&config, &mut target, &candidate, false);
        executions += 1;

        if found.anything(feedback.guided) {
            if from_i2s {
                cmplog_solved += 1;
            }
            last_new_at = executions;
            let hash = fnv64(&candidate);
            if seen_hashes.insert(hash) {
                if found.edges == 0 && found.features == 0 {
                    state_finds += 1;
                }
                let saved = candidate.clone();
                if active {
                    // Run one CmpLog trace on this newly interesting input to unlock deeper
                    // branches (without SanCov, there are no comparisons to trace).
                    let (_, cmps) = feedback.exec(&config, &mut target, &saved, true);
                    executions += 1;
                    dict.absorb_cmplog(&cmps);
                    let cands = generate_i2s_candidates(&saved, &cmps, i2s_per_find);
                    push_i2s(&mut i2s_queue, cands);
                }

                if let Some(corpus_dir) = &config.corpus_dir {
                    report_unsaved(save_artifact(corpus_dir, "corpus", hash, &saved));
                }
                corpus.push(Entry { input: saved, states: found.state_set });
            }
        } else if active && i2s_queue.is_empty() && executions - last_new_at >= 256 {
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
        elapsed: started.elapsed(),
        sancov: active,
    };

    eprintln!(
        "fuzz[{}]: mode={} execs={} ({:.0}/s) seeds={} corpus={} edges={}/{} features={} cmplog_hits={} states={} state_finds={} elapsed={:.2}s",
        config.name,
        if stats.sancov { "sancov+cmplog" } else { "smoke" },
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
        stats.elapsed.as_secs_f64(),
    );

    stats
}

/// The corpus entry the next mutation starts from: a quarter of the time, when the target reports
/// states, the one holding the rarest state tuple (the fewest executions reached it), so the run
/// works outward from the combinations it has seen least; otherwise half from the newer half
/// (recency bias) and half uniformly.
fn select_corpus_index(corpus: &[Entry], states: Option<&StateMap>, rng: &mut Rng) -> usize {
    if corpus.len() <= 1 {
        return 0;
    }
    if let Some(states) = states.filter(|s| s.len() > 0)
        && rng.below(4) == 0
        && let Some(idx) = rarest_entry(corpus, states, rng)
    {
        return idx;
    }
    if rng.bool() {
        let recent_start = corpus.len() / 2;
        recent_start + rng.below(corpus.len() - recent_start)
    } else {
        rng.below(corpus.len())
    }
}

/// The entry whose rarest state tuple is rarest of all, ties broken uniformly at random.
fn rarest_entry(corpus: &[Entry], states: &StateMap, rng: &mut Rng) -> Option<usize> {
    let mut best: Option<(u32, usize)> = None;
    let mut ties = 0usize;
    for (idx, entry) in corpus.iter().enumerate() {
        let Some(rarity) = states.rarity(&entry.states) else { continue };
        match best {
            Some((least, _)) if rarity > least => {}
            Some((least, _)) if rarity == least => {
                ties += 1;
                if rng.below(ties + 1) == 0 {
                    best = Some((rarity, idx));
                }
            }
            _ => {
                best = Some((rarity, idx));
                ties = 0;
            }
        }
    }
    best.map(|(_, idx)| idx)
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
}
