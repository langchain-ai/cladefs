// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzzing loop, corpus management, seed loading, and crash minimization.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::alloc::HeapGuard;
use crate::mutator::{Dictionary, Rng, generate_i2s_candidates, mutate};
use crate::running::{Running, Watchdog};
use crate::sancov::{CmpLogGuard, CoverageMap, sancov_active};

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
        }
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
pub fn run<F>(config: FuzzConfig, target: F) -> FuzzStats
where
    F: FnMut(&[u8]),
{
    run_with_fixup(config, target, |_, _| {})
}

/// Runs coverage-guided fuzzing on `target` with a post-mutation `fixup` callback.
///
/// `fixup(buf, rng)` is called after mutation (typically ~50% of the time inside the fixup itself)
/// so checksummed/CRC-guarded formats can repair their checksums after structural byte mutations
/// while still exercising corrupted checksums on the remaining iterations.
pub fn run_with_fixup<F, M>(config: FuzzConfig, mut target: F, mut fixup: M) -> FuzzStats
where
    F: FnMut(&[u8]),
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
        if let Err(panic) = run_one(&config, &mut target, &replay) {
            std::panic::resume_unwind(panic);
        }
        return FuzzStats {
            executions: 1,
            seeds_loaded: 1,
            corpus_size: 1,
            total_edges: 0,
            covered_edges: 0,
            covered_features: 0,
            cmplog_solved: 0,
            elapsed: Duration::ZERO,
            sancov: sancov_active(),
        };
    }

    // A corpus that can't be kept fails the run here, not each save after it unseen (as a Bazel
    // sandbox's read-only file system would have it): the next night would start from nothing.
    if let Some(dir) = &config.corpus_dir
        && let Err(err) = std::fs::create_dir_all(dir)
    {
        panic!("fuzz[{}]: corpus directory {}: {err}", config.name, dir.display());
    }

    let started = Instant::now();
    let mut rng = Rng::new(config.seed ^ fnv64(config.name.as_bytes()));
    let mut coverage = CoverageMap::new();
    let active = coverage.total_edges() > 0;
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

    let mut corpus: Vec<Vec<u8>> = Vec::new();
    let mut seen_hashes: HashSet<u64> = HashSet::new();
    let mut i2s_queue: Vec<Vec<u8>> = Vec::new();
    let mut executions = 0u64;
    let mut cmplog_solved = 0u64;

    // Seed phase: replay every seed, measure initial coverage, and trace CmpLog on each seed.
    for mut seed in initial_seeds {
        if seed.len() > config.max_len {
            seed.truncate(config.max_len);
        }
        let hash = fnv64(&seed);
        if !seen_hashes.insert(hash) {
            continue;
        }
        let (new_edges, new_features, cmps) =
            exec_traced(&config, &mut coverage, &mut target, &seed);
        executions += 1;
        if active {
            dict.absorb_cmplog(&cmps);
            let cands = generate_i2s_candidates(&seed, &cmps, 32);
            i2s_queue.extend(cands);
        }
        if !active || new_edges > 0 || new_features > 0 || corpus.is_empty() {
            corpus.push(seed);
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

        let from_i2s = if let Some(cand) = i2s_queue.pop() {
            candidate = cand;
            true
        } else {
            // Favor newer and smaller corpus entries slightly via biased index selection.
            let base_idx = select_corpus_index(&corpus, &mut rng);
            candidate.clear();
            candidate.extend_from_slice(&corpus[base_idx]);
            let other = if corpus.len() > 1 {
                Some(corpus[rng.below(corpus.len())].as_slice())
            } else {
                None
            };
            mutate(&mut candidate, other, &dict, config.max_len, &mut rng);
            fixup(&mut candidate, &mut rng);
            false
        };

        let (new_edges, new_features) = exec_fast(&config, &mut coverage, &mut target, &candidate);
        executions += 1;

        if active && (new_edges > 0 || new_features > 0) {
            if from_i2s {
                cmplog_solved += 1;
            }
            last_new_at = executions;
            let hash = fnv64(&candidate);
            if seen_hashes.insert(hash) {
                let saved = candidate.clone();
                // Run one CmpLog trace on this newly interesting input to unlock deeper branches.
                let (_, _, cmps) = exec_traced(&config, &mut coverage, &mut target, &saved);
                executions += 1;
                dict.absorb_cmplog(&cmps);
                let cands = generate_i2s_candidates(&saved, &cmps, 48);
                i2s_queue.extend(cands);

                if let Some(corpus_dir) = &config.corpus_dir {
                    report_unsaved(save_artifact(corpus_dir, "corpus", hash, &saved));
                }
                corpus.push(saved);
            }
        } else if active && i2s_queue.is_empty() && executions - last_new_at >= 256 {
            // Periodically re-trace a random corpus item with CmpLog if exploration stalls.
            last_new_at = executions;
            let idx = rng.below(corpus.len());
            let sample = corpus[idx].clone();
            let (_, _, cmps) = exec_traced(&config, &mut coverage, &mut target, &sample);
            executions += 1;
            dict.absorb_cmplog(&cmps);
            let cands = generate_i2s_candidates(&sample, &cmps, 24);
            i2s_queue.extend(cands);
        }
    }

    let stats = FuzzStats {
        executions,
        seeds_loaded,
        corpus_size: corpus.len(),
        total_edges: coverage.total_edges(),
        covered_edges: coverage.covered_edges(),
        covered_features: coverage.covered_features(),
        cmplog_solved,
        elapsed: started.elapsed(),
        sancov: active,
    };

    eprintln!(
        "fuzz[{}]: mode={} execs={} ({:.0}/s) seeds={} corpus={} edges={}/{} features={} cmplog_hits={} elapsed={:.2}s",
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
        stats.elapsed.as_secs_f64(),
    );

    stats
}

fn select_corpus_index(corpus: &[Vec<u8>], rng: &mut Rng) -> usize {
    if corpus.len() <= 1 {
        return 0;
    }
    // 50% recent half (recency bias), 50% uniform across full corpus.
    if rng.bool() {
        let recent_start = corpus.len() / 2;
        recent_start + rng.below(corpus.len() - recent_start)
    } else {
        rng.below(corpus.len())
    }
}

fn exec_fast<F>(
    config: &FuzzConfig,
    coverage: &mut CoverageMap,
    target: &mut F,
    input: &[u8],
) -> (usize, usize)
where
    F: FnMut(&[u8]),
{
    if let Err(payload) = run_one(config, target, input) {
        coverage.clear_live_counters();
        handle_crash(config, target, input, payload);
    }
    coverage.harvest()
}

/// Runs `target` on `input` once, under the input's heap budget, and catches its panic: entered as
/// [`Running`] for the watchdog's bound, and for a report that ends the process to name the input.
fn run_one<F>(config: &FuzzConfig, target: &mut F, input: &[u8]) -> std::thread::Result<()>
where
    F: FnMut(&[u8]),
{
    let _running = Running::enter(input);
    let _heap = HeapGuard::enter(config.heap_limit_bytes);
    catch_unwind(AssertUnwindSafe(|| target(input)))
}

fn exec_traced<F>(
    config: &FuzzConfig,
    coverage: &mut CoverageMap,
    target: &mut F,
    input: &[u8],
) -> (usize, usize, Vec<crate::sancov::CmpEntry>)
where
    F: FnMut(&[u8]),
{
    let cmp_guard = CmpLogGuard::start();
    let result = run_one(config, target, input);
    let cmps = cmp_guard.finish();
    if let Err(payload) = result {
        coverage.clear_live_counters();
        handle_crash(config, target, input, payload);
    }
    let (new_edges, new_features) = coverage.harvest();
    (new_edges, new_features, cmps)
}

fn handle_crash<F>(
    config: &FuzzConfig,
    target: &mut F,
    failing: &[u8],
    original_panic: Box<dyn std::any::Any + Send>,
) -> !
where
    F: FnMut(&[u8]),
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
    F: FnMut(&[u8]),
{
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut best = failing.to_vec();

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
    F: FnMut(&[u8]),
{
    run_one(config, target, input).is_err()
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
        let mut target = |b: &[u8]| {
            if b.windows(4).any(|w| w == b"BOOM") {
                panic!("found boom");
            }
        };
        let shrunk = minimize_crash(&cfg, &mut target, &input);
        assert_eq!(shrunk, b"BOOM");
    }

    /// A crash's report carries its panic's message, a literal's or a
    /// formatted one's (an `assert_eq!`'s), so that a log names the failure.
    #[test]
    fn crash_report_carries_the_panic_message() {
        let cfg = FuzzConfig::new("message_test").heap_limit_bytes(0);
        let mut target = |b: &[u8]| match b {
            b"lit" => panic!("a literal"),
            _ => assert_eq!(b.len(), 1),
        };
        for (input, expected) in [(&b"lit"[..], "a literal"), (b"fmt", "left: 3")] {
            let original = catch_unwind(AssertUnwindSafe(|| target(input))).unwrap_err();
            let report =
                catch_unwind(AssertUnwindSafe(|| handle_crash(&cfg, &mut target, input, original)))
                    .unwrap_err();
            let report = panic_message(report);
            assert!(report.contains(expected), "{report}");
        }
    }
}
