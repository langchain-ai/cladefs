// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 16526: what a ForkCell costs on a cloud's bucket, and where its time goes, measured.
//!
//! Daemons serving on threads of this process, a host each, share a file bucket whose requests
//! wait as a cloud's do (`CLADEFS_BUCKET_LATENCY_MODEL`, `s3-standard` unless the environment
//! names another; `bucket_cell::faults::Model`). On the first host, a base cell of
//! `CLADEFS_FORK_PROFILE_EXTENTS` extents of 64 KiB (256) and a version of it, uploaded. Then,
//! `CLADEFS_FORK_PROFILE_FORKS` times each (10), what a VM's boot asks of a host, each step timed
//! from the caller's side:
//!
//! - `version-here`: a fork of the version on its own host, warm; the child's StatCell; its first
//!   open over the VM socket, and a read of one of the base's extents through it;
//! - `live-here`: a fork of the base cell itself (`version` 0), a commit of it where it is;
//! - `fresh-daemon`: a new host's first request of the bucket, its making an empty cell;
//! - `version-cold`: then, on that host, whose memory and disks hold nothing of the version, a
//!   fork of it, and the same StatCell, open and read, the read the bucket's: each iteration a
//!   host of its own.
//!
//! Each step's spans (the daemon's, `bucket_cell::trace`, kept in memory) are those started within
//! it: what it waited for, and what it set going. For each kind of step it prints each iteration's
//! time (`STEP`), their spread (`SUMMARY`), the bucket's requests of a step by kind and key
//! (`REQUESTS`): how many and how long, and for how much of the step any was outstanding; and the
//! span tree of the median iteration (`TREE`), and of the slowest if it took twice the median
//! (`TAIL`), each span's start and length from the step's start: which requests a step waited for
//! one after another.
//!
//! On hotbed: `hotbed run -- env CLADEFS_BUCKET_LATENCY_MODEL=s3-standard cargo nextest run -p
//! cladefs --test fork_profile --run-ignored only --no-capture`. Its numbers, and what they showed,
//! are docs/measurements/fork-cell-under-s3-latency-2026-12-06.md.

// cladefs: the daemon's, on Linux and macOS (board 13065).
#![cfg(not(madsim))]

mod common;

use cladefs::{CellClient, CellId, ExtentId, VolatileSlice, VolatileSliceMut};
use common::daemon::{CAPACITY, Daemon};
use opentelemetry_sdk::trace::{InMemorySpanExporter, Sampler, SimpleSpanProcessor, SpanData};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

/// An extent's size: the base's, and a read's.
const EXTENT: usize = 64 << 10;

#[test]
#[ignore = "a measurement under a cloud's latency (board 16526): run it alone, --no-capture"]
fn fork_cell_under_a_clouds_latency() {
    let dir = tempfile::tempdir().unwrap();
    let model = setting("CLADEFS_BUCKET_LATENCY_MODEL", "s3-standard".to_owned());
    let extents: u64 = setting("CLADEFS_FORK_PROFILE_EXTENTS", 256);
    assert!(extents > 0, "CLADEFS_FORK_PROFILE_EXTENTS: a base of no extents has none to read");
    let forks: usize = setting("CLADEFS_FORK_PROFILE_FORKS", 10);
    // The bucket's files in memory where the host has some: its requests cost what the model
    // says and no more. A file bucket syncs each write, and a test host's own disk may stall a
    // sync for seconds (a hotbed workspace's is a cell of cladefs's, whose commits wait on its
    // uploads): those were 5-12 s writes no cloud's model makes.
    let shm = Path::new("/dev/shm");
    let bucket = match shm.is_dir() {
        true => tempfile::tempdir_in(shm).unwrap(),
        false => tempfile::tempdir_in(dir.path()).unwrap(),
    };
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet: no bucket is made before this.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}/", bucket.path().display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
        std::env::set_var("CLADEFS_BUCKET_LATENCY_MODEL", &model);
    }
    let exporter = InMemorySpanExporter::default();
    cladefs::cladefsd::otel::install(Sampler::AlwaysOn, SimpleSpanProcessor::new(exporter.clone()));
    println!(
        "MODEL {model} extents={extents} extent-bytes={EXTENT} forks={forks} bucket={}",
        bucket.path().display()
    );

    let mut here = daemon(dir.path(), "here");
    let base = CellClient::connect_new(&here.vms, 0, CAPACITY).unwrap();
    let cell = CellId { tenant: 0, id: base.cell() };
    for sequence in 1..=extents {
        let extent = ExtentId { cell: cell.id, sequence };
        base.write(extent, 0, &[VolatileSlice::from(&pattern(sequence)[..])]).unwrap();
    }
    base.commit(Some(b"base")).unwrap();
    let version = base.make_version().unwrap();
    drop(base);
    here.wait_closed(cell);
    let synced = Instant::now();
    here.sync(cell).unwrap();
    println!("BASE cell={cell} version={} sync-ms={:.1}", version.version, ms(synced.elapsed()));

    let mut steps = Steps::default();
    for iteration in 0..forks {
        let child = steps.time("version-here", "ForkCell", iteration, || {
            here.fork_version(version, None).unwrap()
        });
        open_and_read(&mut steps, "version-here", iteration, &mut here, child, cell, extents);
    }
    for iteration in 0..forks {
        steps.time("live-here", "ForkCell", iteration, || here.fork(cell, None).unwrap());
    }
    for iteration in 0..forks {
        // A host of its own each time, so that each fork is its host's first of the version; its
        // first request of the bucket, its making a cell, apart.
        let mut cold = daemon(dir.path(), &format!("cold-{iteration}"));
        let empty = CellId { tenant: 0, id: 0 };
        steps.time("fresh-daemon", "CreateCell", iteration, || cold.create(empty, None).unwrap());
        let child = steps.time("version-cold", "ForkCell", iteration, || {
            cold.fork_version(version, None).unwrap()
        });
        open_and_read(&mut steps, "version-cold", iteration, &mut cold, child, cell, extents);
    }
    steps.report(&exporter.get_finished_spans().unwrap());
}

/// A daemon of its own host, with a disk of its own, in `dir/name`.
fn daemon(dir: &Path, name: &str) -> Daemon {
    let dir = dir.join(name);
    std::fs::create_dir(&dir).unwrap();
    Daemon::cold(&dir)
}

/// The child's StatCell, its first open, and a read of one of `base`'s extents through it, each a
/// step of `scenario`'s, the extent read one of the `extents` written; then the child closed.
fn open_and_read(
    steps: &mut Steps,
    scenario: &'static str,
    iteration: usize,
    daemon: &mut Daemon,
    child: CellId,
    base: CellId,
    extents: u64,
) {
    steps.time(scenario, "StatCell", iteration, || daemon.stat(child).unwrap());
    let client = steps.time(scenario, "open", iteration, || daemon.open(child));
    let sequence = 1 + iteration as u64 % extents;
    let mut read = vec![0; EXTENT];
    steps.time(scenario, "read", iteration, || {
        let extent = ExtentId { cell: base.id, sequence };
        client.read(extent, 0, &mut [VolatileSliceMut::from(&mut read[..])]).unwrap()
    });
    assert!(read == pattern(sequence), "{child} reads other bytes of {base}'s extent {sequence}");
    drop(client);
    daemon.wait_closed(child);
}

/// The environment's `name`, or `default`.
fn setting<T: std::str::FromStr>(name: &str, default: T) -> T {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => {
            value.parse().unwrap_or_else(|_| panic!("{name}={value}: not one"))
        }
        _ => default,
    }
}

/// Extent `sequence`'s bytes, unlike any other's, which compress no smaller.
fn pattern(sequence: u64) -> Vec<u8> {
    let mut state = sequence.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..EXTENT)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// One step timed: its scenario, what it did, which iteration, and when, by the clock spans are
/// dated by; and how long it took, by a clock that only goes forward.
struct Step {
    scenario: &'static str,
    name: &'static str,
    iteration: usize,
    started: SystemTime,
    ended: SystemTime,
    took: Duration,
}

#[derive(Default)]
struct Steps(Vec<Step>);

impl Steps {
    /// `step`'s answer, its time noted.
    fn time<T>(
        &mut self,
        scenario: &'static str,
        name: &'static str,
        iteration: usize,
        step: impl FnOnce() -> T,
    ) -> T {
        let (started, timer) = (SystemTime::now(), Instant::now());
        let answer = step();
        let (ended, took) = (SystemTime::now(), timer.elapsed());
        self.0.push(Step { scenario, name, iteration, started, ended, took });
        answer
    }

    /// Prints each kind of step's times, the bucket's requests it made and the median iteration's
    /// tree of `spans`.
    fn report(&self, spans: &[SpanData]) {
        let mut kinds: Vec<(&str, &str)> = Vec::new();
        for step in &self.0 {
            if !kinds.contains(&(step.scenario, step.name)) {
                kinds.push((step.scenario, step.name));
            }
        }
        for (scenario, name) in kinds {
            let steps: Vec<&Step> = self
                .0
                .iter()
                .filter(|step| (step.scenario, step.name) == (scenario, name))
                .collect();
            let took = |step: &Step| ms(step.took);
            for step in &steps {
                let within = within(spans, step);
                let bucket: Vec<&SpanData> =
                    within.iter().copied().filter(|span| is_bucket(span)).collect();
                println!(
                    "STEP {scenario} {name} iteration={} ms={:.1} bucket-requests={} \
                     bucket-busy-ms={:.1} bucket-waves={}",
                    step.iteration,
                    took(step),
                    bucket.len(),
                    busy(&bucket, step).0,
                    busy(&bucket, step).1,
                );
            }
            let mut sorted: Vec<&Step> = steps.clone();
            sorted.sort_by(|a, b| took(a).total_cmp(&took(b)));
            let at = |q: f64| took(sorted[((sorted.len() - 1) as f64 * q).round() as usize]);
            println!(
                "SUMMARY {scenario} {name} n={} min-ms={:.1} p50-ms={:.1} p90-ms={:.1} \
                 max-ms={:.1}",
                sorted.len(),
                at(0.0),
                at(0.5),
                at(0.9),
                at(1.0)
            );
            requests(scenario, name, spans, &steps);
            let median = sorted[sorted.len() / 2];
            println!(
                "TREE {scenario} {name} iteration={} ms={:.1}",
                median.iteration,
                took(median)
            );
            tree(&within(spans, median), median);
            // The slowest too, if it is far off the median: what its tail waited for.
            let slowest = sorted[sorted.len() - 1];
            if took(slowest) > 2.0 * took(median) {
                println!(
                    "TAIL {scenario} {name} iteration={} ms={:.1}",
                    slowest.iteration,
                    took(slowest)
                );
                tree(&within(spans, slowest), slowest);
            }
        }
    }
}

/// The spans started within `step`.
fn within<'a>(spans: &'a [SpanData], step: &Step) -> Vec<&'a SpanData> {
    let mut within: Vec<&SpanData> = spans
        .iter()
        .filter(|span| span.start_time >= step.started && span.start_time <= step.ended)
        .collect();
    within.sort_by_key(|span| span.start_time);
    within
}

fn is_bucket(span: &SpanData) -> bool {
    span.name.starts_with("bucket.")
}

/// For how long, of `step`, any of `requests` was outstanding, in milliseconds; and in how many
/// waves, each a stretch with one outstanding at least: how many round trips the step waited for
/// one after another, at least.
fn busy(requests: &[&SpanData], step: &Step) -> (f64, usize) {
    let mut intervals: Vec<(SystemTime, SystemTime)> =
        requests.iter().map(|span| (span.start_time, span.end_time.min(step.ended))).collect();
    intervals.sort();
    let (mut total, mut waves) = (Duration::ZERO, 0);
    let mut open: Option<(SystemTime, SystemTime)> = None;
    for (start, end) in intervals {
        match &mut open {
            Some((_, until)) if start <= *until => *until = (*until).max(end),
            _ => {
                if let Some((from, until)) = open.take() {
                    total += until.duration_since(from).unwrap_or_default();
                }
                waves += 1;
                open = Some((start, end));
            }
        }
    }
    if let Some((from, until)) = open {
        total += until.duration_since(from).unwrap_or_default();
    }
    (ms(total), waves)
}

/// The bucket's requests of each of `steps`, by kind and key, a step's on average: how many, and
/// how long each took.
fn requests(scenario: &str, name: &str, spans: &[SpanData], steps: &[&Step]) {
    let mut by: BTreeMap<(String, String), (usize, Duration)> = BTreeMap::new();
    for step in steps {
        for span in within(spans, step).into_iter().filter(|span| is_bucket(span)) {
            let took = span.end_time.duration_since(span.start_time).unwrap_or_default();
            let counted = by.entry((span.name.to_string(), key(span))).or_default();
            counted.0 += 1;
            counted.1 += took;
        }
    }
    for ((kind, key), (count, took)) in by {
        println!(
            "REQUESTS {scenario} {name} {kind} {key} per-step={:.1} mean-ms={:.1}",
            count as f64 / steps.len() as f64,
            ms(took) / count as f64
        );
    }
}

/// A bucket request's object key, its IDs and numbers as `*`, so that one kind of object's keys
/// are one.
fn key(span: &SpanData) -> String {
    let attribute = span
        .attributes
        .iter()
        .find(|attribute| attribute.key.as_str() == bucket_cell::trace::OBJECT_KEY);
    let Some(attribute) = attribute else { return "-".to_owned() };
    let key = attribute.value.as_str();
    let mut normal = String::new();
    for (i, part) in key.split('/').enumerate() {
        if i > 0 {
            normal.push('/');
        }
        let mut word = String::new();
        let flush = |word: &mut String, normal: &mut String| {
            if word.chars().any(|c| c.is_ascii_digit()) {
                normal.push('*');
            } else {
                normal.push_str(word);
            }
            word.clear();
        };
        for c in part.chars() {
            if c.is_ascii_alphanumeric() {
                word.push(c);
            } else {
                flush(&mut word, &mut normal);
                normal.push(c);
            }
        }
        flush(&mut word, &mut normal);
    }
    normal
}

/// Prints `spans` as a tree, each under its parent if that is among them, with its start and its
/// length from `step`'s start.
fn tree(spans: &[&SpanData], step: &Step) {
    let ids: HashMap<_, usize> =
        spans.iter().enumerate().map(|(i, span)| (span.span_context.span_id(), i)).collect();
    let mut children: HashMap<Option<usize>, Vec<usize>> = HashMap::new();
    for (i, span) in spans.iter().enumerate() {
        children.entry(ids.get(&span.parent_span_id).copied()).or_default().push(i);
    }
    let mut stack: Vec<(usize, usize)> =
        children.get(&None).into_iter().flatten().rev().map(|&i| (i, 0)).collect();
    while let Some((i, depth)) = stack.pop() {
        let span = spans[i];
        let start = span.start_time.duration_since(step.started).unwrap_or_default();
        let took = span.end_time.duration_since(span.start_time).unwrap_or_default();
        let key = if is_bucket(span) { format!(" {}", key(span)) } else { String::new() };
        println!("  +{:8.1} {:8.1}  {}{}{key}", ms(start), ms(took), "  ".repeat(depth), span.name);
        if let Some(under) = children.get(&Some(i)) {
            stack.extend(under.iter().rev().map(|&child| (child, depth + 1)));
        }
    }
}
