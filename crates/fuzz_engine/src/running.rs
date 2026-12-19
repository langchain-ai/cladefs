// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The input the target runs on now, and the [`Watchdog`] that bounds how long it runs.
//!
//! What has to end the process in the middle of an input, an allocation past its heap budget
//! ([`crate::alloc`]) or an input running past its time bound ([`Watchdog`]), says which input it
//! was, so that it can be replayed: the engine's own checks, between inputs, never come then, and
//! nor does libtest's report, whose capture of a test's output dies with the process (board
//! 17731's abort said nothing; board 17911's hang ran into Bazel's timeout, naming nothing).
//!
//! The input is the process's, as one fuzz test runs at a time in its binary
//! (`cladefs_rust_fuzz_test`'s `--test-threads=1`).

use std::fs::File;
use std::io::Write;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The run of the target on one input: the input, copied once as it starts, so that a report
/// shares it without allocating, and since when.
#[derive(Clone)]
struct Run {
    input: Arc<[u8]>,
    since: Instant,
}

/// The process's: one fuzz test runs at a time in its binary. `None` between inputs.
static CURRENT: Mutex<Option<Run>> = Mutex::new(None);

/// A poisoned lock still holds the input: a panicking target is what the engine catches.
fn current() -> MutexGuard<'static, Option<Run>> {
    CURRENT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The run of the target on one input, from its entering to its drop: the input that a report
/// ending the process names, and since when it runs. One entered inside another restores the
/// outer one's on drop, its clock running on.
pub struct Running {
    outer: Option<Run>,
}

impl Running {
    /// Starts the run of the target on `input`, which it copies: a report from another thread may
    /// race this run's end, and a copy outlives it. Entered before a [`crate::HeapGuard`], so that
    /// the copy can't go past the budget.
    pub fn enter(input: &[u8]) -> Self {
        let run = Run { input: Arc::from(input), since: Instant::now() };
        Self { outer: current().replace(run) }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        *current() = self.outer.take();
    }
}

/// The process's stderr, written to without [`std::io::Stderr`]'s lock, which a hung target may
/// hold, nor through `eprintln!`, whose output libtest captures and loses with the process.
pub(crate) fn stderr() -> ManuallyDrop<File> {
    // SAFETY: descriptor 2 is the process's for its whole life; `ManuallyDrop` never closes it.
    ManuallyDrop::new(unsafe { File::from_raw_fd(2) })
}

/// Says on stderr how to replay the input running now, for a report ending the process from the
/// thread running it, which may have just run out of heap: it allocates nothing.
pub(crate) fn write_current_replay(err: &mut impl Write) -> std::io::Result<()> {
    // One held elsewhere is being entered, maybe by this very thread (whose copy then went past a
    // budget), so it is skipped, not waited on.
    let run = match CURRENT.try_lock() {
        Ok(current) => current.clone(),
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().clone(),
        Err(TryLockError::WouldBlock) => {
            return writeln!(err, "fuzz_engine: the input was being entered; not printed");
        }
    };
    match run {
        Some(run) => write_replay(err, &run.input),
        None => writeln!(err, "fuzz_engine: no input was running"),
    }
}

/// Says on stderr how to replay `input`, its hex in chunks from the stack.
fn write_replay(err: &mut impl Write, input: &[u8]) -> std::io::Result<()> {
    // An empty `CLADEFS_FUZZ_REPLAY_HEX` reads as unset, so an empty input replays from a file.
    if input.is_empty() {
        return writeln!(err, "fuzz_engine: replay with CLADEFS_FUZZ_REPLAY_FILE=/dev/null");
    }
    write!(err, "fuzz_engine: replay with CLADEFS_FUZZ_REPLAY_HEX=")?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 512];
    for chunk in input.chunks(buf.len() / 2) {
        for (pair, &b) in buf.chunks_exact_mut(2).zip(chunk) {
            pair.copy_from_slice(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0f)]]);
        }
        err.write_all(&buf[..chunk.len() * 2])?;
    }
    writeln!(err)
}

/// Bounds each input's run: one running past `bound` is a finding, a hang, which the watchdog
/// reports as the engine reports a crash, saves as an artifact, and ends the process on, as no
/// thread can be stopped in the middle of what it does. Watches from its start to its drop.
pub(crate) struct Watchdog {
    stopped: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Starts watching the inputs of the harness `name`, saving a hung one in `artifacts`.
    pub(crate) fn start(name: &str, bound: Duration, artifacts: Option<PathBuf>) -> Self {
        let stopped = Arc::new((Mutex::new(false), Condvar::new()));
        let watching = Arc::clone(&stopped);
        let name = name.to_owned();
        // Often enough to end a hang soon after its bound; rarely enough to cost a run nothing.
        let every = (bound / 8).clamp(Duration::from_millis(10), Duration::from_secs(1));
        let thread = std::thread::Builder::new()
            .name(format!("fuzz-watchdog-{name}"))
            .spawn(move || {
                let (lock, wake) = &*watching;
                let mut stop = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*stop {
                    if let Some(input) = running_past(bound) {
                        hung(&name, bound, &input, artifacts.as_deref());
                    }
                    stop = wake.wait_timeout(stop, every).unwrap_or_else(PoisonError::into_inner).0;
                }
            })
            .expect("spawning the fuzz watchdog");
        Self { stopped, thread: Some(thread) }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        let (lock, wake) = &*self.stopped;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_one();
        if let Some(thread) = self.thread.take() {
            // It ends the process rather than panic; a panic there is already said on stderr.
            let _ = thread.join();
        }
    }
}

/// The input running since `bound` ago or longer, if one is: the time taken before the lock, so
/// that the input found under it, which started before `now` and runs on, ran all of `bound`,
/// however late the lock comes; its bytes shared, not copied, under the target's heap budget.
fn running_past(bound: Duration) -> Option<Arc<[u8]>> {
    let now = Instant::now();
    current()
        .as_ref()
        .filter(|run| now.saturating_duration_since(run.since) >= bound)
        .map(|run| Arc::clone(&run.input))
}

/// Reports `input`, which ran past `bound`, in the engine's crash report's form, which
/// `scripts/fuzz-digest.py` reads; saves it; and ends the process.
#[cold]
fn hung(name: &str, bound: Duration, input: &[u8], artifacts: Option<&Path>) -> ! {
    // The process ends here: what the report allocates mustn't end it first.
    crate::alloc::lift_limit();
    let mut err = stderr();
    // A report that fails to write has nowhere else to go, and the exit follows either way.
    let _ = writeln!(
        err,
        "\n=== FUZZ CRASH in `{name}` ===\n\
         panic: hang: one input ran past its bound of {:.1}s (CLADEFS_FUZZ_INPUT_SECS)\n\
         original_len={len} minimized_len={len} (a hang is not minimized)",
        bound.as_secs_f64(),
        len = input.len(),
    )
    .and_then(|()| write_replay(&mut *err, input));
    // After the report, which a stalled disk can't then hold up.
    if let Some(dir) = artifacts
        && let Err(unsaved) =
            crate::engine::save_artifact(dir, "hang", crate::engine::fnv64(input), input)
    {
        // Said as the report was, the exit following either way.
        let _ = writeln!(err, "{unsaved}");
    }
    // As a test's panic ends it, libtest's own failure code.
    std::process::exit(101);
}
