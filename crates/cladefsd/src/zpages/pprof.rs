// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: CPU profiles of the daemon, taken as they are asked for (TASK-672.3), as Go serves
//! them at `/debug/pprof/profile`: `/z/pprof/profile?seconds=N`, the daemon's threads sampled for
//! N seconds, as pprof's protobuf, which `go tool pprof` reads; `/z/pprof/flamegraph?seconds=N`,
//! the same as an SVG flamegraph. N from 1 to [`MOST`], [`DEFAULT`] if not given. Sampled by
//! pprof-rs (Apache-2.0), with SIGPROF, [`FREQUENCY`] times a CPU second, walking frame pointers,
//! which every build here keeps (`.cargo/config.toml`). One at a time: a second asked for while
//! one is taken is refused, `409`, as SIGPROF's timer is the process's. cladefs: a profile whose
//! client hung up ends then, within [`HUNG_UP_EVERY`], rather than sample on for the seconds no one
//! waits for any more, holding one of the HTTP server's turns (board 8559).
//!
//! What sampling costs the daemon: a signal on a thread running, about [`FREQUENCY`] times a
//! second for each, its stack walked; and SIGPROF interrupts system calls, which it restarts
//! (`SA_RESTART`) where the kernel can, the others failing `EINTR`, as Rust's standard library,
//! tokio and the daemon's own loops take.
//!
//! Untagged: samples say the stack alone, not the cell or the request they were for (Census's
//! tags), which pprof-rs keeps no place for.

use crate::http::{Client, Response};
use pprof::protos::Message as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long a profile samples, unless `seconds` says.
pub const DEFAULT: Duration = Duration::from_secs(30);

/// The longest a profile samples.
pub const MOST: Duration = Duration::from_secs(300);

/// How many times a CPU second a thread is sampled: 99, not 100, so that samples don't fall in
/// step with what runs every 10 ms.
pub const FREQUENCY: i32 = 99;

/// cladefs: how often a profile asks whether its client hung up ([`Client::hung_up`]).
const HUNG_UP_EVERY: Duration = Duration::from_millis(250);

/// Set while a profile is taken ([`Profiling`]): one at a time. cladefs: a flag, not a mutex, which
/// a panic while profiling poisoned, every profile after refused as if one were being taken
/// (board 8559).
// The process's profiler, which samples every thread of it: one profile at a time for the process.
static PROFILING: AtomicBool = AtomicBool::new(false);

/// cladefs: the profile being taken, the only one, until it drops, however it does.
struct Profiling;

impl Profiling {
    /// The profile, unless one is being taken.
    fn take() -> Option<Self> {
        // Relaxed on failure: refused, it reads nothing the profile being taken wrote.
        let taken = PROFILING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed);
        // Its Err is the answer, not a failure: one is being taken.
        taken.ok().map(|_| Self)
    }
}

impl Drop for Profiling {
    fn drop(&mut self) {
        PROFILING.store(false, Ordering::Release);
    }
}

/// What a profile is given as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    /// pprof's protobuf, uncompressed, which `go tool pprof` reads as it reads it gzipped.
    Pprof,
    /// An SVG flamegraph (inferno's).
    Flamegraph,
}

/// The page at `/z/pprof{page}`, asked with `query`, of `client`: none, if it hung up first.
pub(super) fn serve(page: &str, query: &str, client: &Client<'_>) -> Option<Response> {
    let format = match page {
        "/profile" => Format::Pprof,
        "/flamegraph" => Format::Flamegraph,
        _ => return Some(Response::not_found()),
    };
    let duration = match seconds(query) {
        Ok(duration) => duration,
        Err(why) => return Some(Response::plain("400 Bad Request", why)),
    };
    let Some(_profiling) = Profiling::take() else {
        return Some(Response::plain("409 Conflict", "a profile is being taken: one at a time"));
    };
    match profile(duration, format, client) {
        Ok(response) => response,
        Err(error) => {
            log::warn!("cladefsd: taking a CPU profile: {error}");
            Some(Response::plain("500 Internal Server Error", format!("taking a profile: {error}")))
        }
    }
}

/// How long `query` asks a profile to sample: its `seconds`, from 1 to [`MOST`]'s, or [`DEFAULT`];
/// why not, if it asks for another.
fn seconds(query: &str) -> Result<Duration, String> {
    let asked = url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "seconds")
        .map(|(_, value)| value.into_owned());
    let Some(asked) = asked else { return Ok(DEFAULT) };
    // Not a number: refused below.
    asked
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
        .filter(|duration| (Duration::from_secs(1)..=MOST).contains(duration))
        .ok_or_else(|| format!("seconds must be 1 to {}, not {asked:?}", MOST.as_secs()))
}

/// The daemon's threads sampled for `duration`, given as `format`: none, if `client` hung up
/// meanwhile.
fn profile(
    duration: Duration,
    format: Format,
    client: &Client<'_>,
) -> Result<Option<Response>, pprof::Error> {
    // cladefs: a panic while profiling, which the tests inject (board 8559).
    fail::fail_point!("cladefsd::pprof::profile");
    let profiler = pprof::ProfilerGuardBuilder::default()
        .frequency(FREQUENCY)
        // Not sampled within them: a signal there would walk, or resolve, through code that may
        // hold the locks doing so takes.
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()?;
    let until = Instant::now() + duration;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(HUNG_UP_EVERY));
        if client.hung_up() {
            log::info!("cladefsd: a CPU profile's client hung up: profiling no more");
            return Ok(None);
        }
    }
    let report = profiler.report().build()?;
    drop(profiler);
    let mut body = Vec::new();
    Ok(Some(match format {
        Format::Pprof => {
            report.pprof()?.encode(&mut body).map_err(std::io::Error::other)?;
            Response::ok("application/octet-stream", body)
        }
        Format::Flamegraph => {
            report.flamegraph(&mut body)?;
            Response::ok("image/svg+xml", body)
        }
    }))
}
