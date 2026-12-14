// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A machine's vCPU threads, and the runs they make together.
//!
//! Every vCPU has a host thread of its own for the machine's whole life:
//! Hypervisor.framework ties a vCPU to the thread that created it, and
//! cladefs's per-thread setup wants it to stay there. Between runs the threads wait. A run starts
//! them all; the caller's thread runs no vCPU, it waits for the run to end.
//!
//! A run ends with one outcome: the first of a vCPU's exit (power-off,
//! reset, triple fault, an error, a panic), a stop request, or the timeout.
//! Whoever records it then stops the others: it sets `stopping` and kicks
//! every vCPU thread out of the guest. Outcomes that come later are
//! dropped, except a stop request, which is kept for the next run. The run
//! returns once every vCPU has stopped, so the machine's state is still
//! between runs.
//!
//! The caller may also wait in steps ([`Vcpus::start`], then
//! [`Vcpus::wait`] with a limit, as often as it likes): a wait that reaches
//! its limit returns with the vCPUs still running, undisturbed. The run's
//! own timeout is enforced by whoever waits.
//!
//! Between runs, work can be sent to every vCPU's own thread ([`Vcpus::on_each`]):
//! Hypervisor.framework lets only the thread that created a vCPU read or set its state, so a
//! snapshot and a restore go through there.
//!
//! The coordination is generic over the vCPU loop ([`VcpuLoop`]), so that
//! its unit tests run fake vCPUs without a VM.

use std::ops::ControlFlow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::thread::JoinHandle;
use std::time::Instant;

use crate::backend::kick::{KickTarget, VcpuThreadScope};
use crate::error::{Error, Result};
use crate::machine::ExitReason;
use crate::stop::StopShared;

/// What a vCPU thread runs.
pub(crate) trait VcpuLoop: Send + 'static {
    /// What the kick needs to reach this vCPU (`backend::kick`), which must stay valid as long as
    /// the value lives.
    fn kick_target(&mut self) -> KickTarget;

    /// Runs the vCPU until it ends the run (`Some(outcome)`), or until
    /// [`RunControl::check`], which it calls before every entry into the
    /// guest, says to stop.
    fn run(&mut self, ctl: &RunControl<'_>) -> Option<Result<ExitReason>>;
}

/// What a running vCPU asks before it enters the guest.
pub(crate) struct RunControl<'a> {
    shared: &'a Shared,
}

impl RunControl<'_> {
    /// Whether the vCPU should stop instead of entering the guest:
    /// `Break(None)` when the machine is stopping, `Break(Some(Stopped))`
    /// when this vCPU is the first to see a stop request.
    ///
    /// The kick sets `immediate_exit` after the flags it signals, so a vCPU
    /// that clears `immediate_exit` before calling this never loses a kick.
    pub(crate) fn check(&self) -> ControlFlow<Option<Result<ExitReason>>> {
        if self.shared.stopping.load(Ordering::SeqCst) {
            return ControlFlow::Break(None);
        }
        if let Some(failure) = self.shared.stop.failure() {
            return ControlFlow::Break(Some(Err(failure)));
        }
        if self.shared.stop.take_request() {
            return ControlFlow::Break(Some(Ok(ExitReason::Stopped)));
        }
        ControlFlow::Continue(())
    }
}

struct Shared {
    state: Mutex<State>,
    /// vCPU threads wait on it for a run (or the end).
    start: Condvar,
    /// The caller waits on it for the vCPUs to stop.
    parked: Condvar,
    /// The run is ending: vCPUs stop before entering the guest again.
    stopping: AtomicBool,
    stop: Arc<StopShared>,
}

/// Work for one vCPU's thread, between runs ([`Vcpus::on_each`]).
type Job = Box<dyn FnOnce() + Send>;

/// What a vCPU's thread does with its vCPU, between runs, for [`Vcpus::on_each`].
pub(crate) type VcpuJob<V, R> = Box<dyn FnOnce(&mut V) -> Result<R> + Send>;

#[derive(Default)]
struct State {
    /// Counts runs; a vCPU thread runs once for each.
    generation: u64,
    /// The machine is dropped: threads exit.
    quit: bool,
    /// Work waiting for each vCPU's thread, by vCPU.
    jobs: Vec<Option<Job>>,
    /// vCPU threads still in the current run.
    running: usize,
    /// The run's outcome.
    outcome: Option<Result<ExitReason>>,
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Ends the run: every vCPU stops before it enters the guest again.
    fn stop_all(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.stop.kick_all();
    }

    /// A vCPU ends the run with `outcome`, unless the run already has one.
    fn finish(&self, outcome: Result<ExitReason>) {
        let mut state = self.state();
        if state.outcome.is_none() {
            state.outcome = Some(outcome);
        } else if matches!(outcome, Ok(ExitReason::Stopped)) {
            // This vCPU consumed a stop request that did not end the run:
            // keep it for the next one, as for a request made between runs.
            self.stop.keep_request();
        }
        drop(state);
        self.stop_all();
    }
}

/// The vCPU threads of one machine.
pub(crate) struct Vcpus<V: VcpuLoop> {
    shared: Arc<Shared>,
    vcpus: Vec<Arc<Mutex<V>>>,
    threads: Vec<JoinHandle<()>>,
    /// A run is in progress: started, its outcome not yet returned.
    in_run: bool,
    /// The run in progress's timeout, until it is enforced.
    deadline: Option<Instant>,
}

impl<V: VcpuLoop> Vcpus<V> {
    /// Starts a thread for each of `vcpus`, which wait for [`Vcpus::start`].
    pub(crate) fn spawn(vcpus: Vec<V>, stop: Arc<StopShared>) -> Result<Self> {
        let jobs = vcpus.iter().map(|_| None).collect();
        let mut this = Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State { jobs, ..State::default() }),
                start: Condvar::new(),
                parked: Condvar::new(),
                stopping: AtomicBool::new(false),
                stop,
            }),
            vcpus: Vec::with_capacity(vcpus.len()),
            threads: Vec::with_capacity(vcpus.len()),
            in_run: false,
            deadline: None,
        };
        for (id, vcpu) in vcpus.into_iter().enumerate() {
            let id = id as u32;
            let vcpu = Arc::new(Mutex::new(vcpu));
            let (ready_tx, ready_rx) = mpsc::sync_channel(1);
            let (thread_vcpu, shared) = (vcpu.clone(), this.shared.clone());
            let thread = std::thread::Builder::new()
                .name(format!("vcpu{id}"))
                .spawn(move || vcpu_thread(id, thread_vcpu, shared, ready_tx))
                .map_err(|source| Error::Hypervisor { op: "start a vCPU thread", source })?;
            this.vcpus.push(vcpu);
            this.threads.push(thread);
            // A thread that cannot set itself up exits after saying why;
            // dropping `this` joins the ones started so far.
            ready_rx.recv().unwrap_or_else(|_| {
                Err(Error::Hypervisor {
                    op: "start a vCPU thread",
                    source: std::io::Error::other("the thread exited during setup"),
                })
            })?;
        }
        Ok(this)
    }

    /// How many vCPUs there are.
    pub(crate) fn len(&self) -> usize {
        self.vcpus.len()
    }

    /// Runs `jobs[i]` on vCPU `i`'s own thread, every vCPU's at once, between runs, and returns
    /// what each returned, in vCPU order: the first error, once every job has ended. One job per
    /// vCPU. A job that panics is an error.
    pub(crate) fn on_each<R: Send + 'static>(&self, jobs: Vec<VcpuJob<V, R>>) -> Result<Vec<R>> {
        assert_eq!(jobs.len(), self.vcpus.len(), "a job per vCPU");
        self.run_jobs(jobs.into_iter().enumerate().collect())
    }

    /// Runs `job` on vCPU `id`'s own thread, between runs, as [`on_each`](Self::on_each) does.
    pub(crate) fn on<R: Send + 'static>(&self, id: usize, job: VcpuJob<V, R>) -> Result<R> {
        let mut done = self.run_jobs(vec![(id, job)])?;
        Ok(done.pop().expect("one job, one answer"))
    }

    /// Runs each job on its vCPU's thread, at once: their answers in their order.
    fn run_jobs<R: Send + 'static>(&self, jobs: Vec<(usize, VcpuJob<V, R>)>) -> Result<Vec<R>> {
        assert!(!self.in_run, "vCPU jobs run between runs");
        let (tx, rx) = mpsc::channel();
        let count = jobs.len();
        {
            let mut state = self.shared.state();
            for (order, (id, job)) in jobs.into_iter().enumerate() {
                let (vcpu, tx) = (self.vcpus[id].clone(), tx.clone());
                let job: Job = Box::new(move || {
                    let done = catch_unwind(AssertUnwindSafe(|| job(&mut lock(&vcpu))))
                        .unwrap_or_else(|panic| Err(panicked(id as u32, &*panic)));
                    // The caller waits for every job's answer.
                    let _ = tx.send((order, done));
                });
                assert!(state.jobs[id].is_none(), "one job of a vCPU's at a time");
                state.jobs[id] = Some(job);
            }
            self.shared.start.notify_all();
        }
        drop(tx);
        let mut done: Vec<Option<Result<R>>> = (0..count).map(|_| None).collect();
        // Each job answers once, as its thread runs it; a thread runs every job it is given
        // before it quits, and quits only when the machine drops, after this returns.
        for (order, outcome) in rx {
            done[order] = Some(outcome);
        }
        done.into_iter()
            .map(|outcome| outcome.expect("every vCPU thread answers its job"))
            .collect()
    }

    /// Whether a run is in progress: [`start`](Vcpus::start)ed, and its
    /// outcome not yet returned by [`wait`](Vcpus::wait).
    pub(crate) fn in_run(&self) -> bool {
        self.in_run
    }

    /// Starts a run of every vCPU, which ends at the first vCPU outcome, a
    /// stop request, [`stop`](Vcpus::stop) or `deadline`. Returns the
    /// outcome at once if the run ends before any vCPU enters the guest (a
    /// stop requested between runs, a deadline already past); otherwise the
    /// run is in progress and [`wait`](Vcpus::wait) returns its outcome.
    pub(crate) fn start(&mut self, deadline: Option<Instant>) -> Option<Result<ExitReason>> {
        assert!(!self.in_run, "a run is already in progress");
        if let Some(failure) = self.shared.stop.failure() {
            return Some(Err(failure));
        }
        if self.shared.stop.take_request() {
            return Some(Ok(ExitReason::Stopped));
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Some(Ok(ExitReason::TimedOut));
        }
        let shared = &*self.shared;
        let mut state = shared.state();
        state.outcome = None;
        state.running = self.threads.len();
        state.generation += 1;
        shared.stopping.store(false, Ordering::SeqCst);
        shared.start.notify_all();
        drop(state);
        self.in_run = true;
        self.deadline = deadline;
        None
    }

    /// Waits for the run in progress to end, enforcing its deadline, until
    /// `until`: returns its outcome once every vCPU has stopped, or `None`,
    /// with the vCPUs still running and never kicked, if the run has no
    /// outcome by `until`. A run that has its outcome is waited for to the
    /// end whatever `until` (its vCPUs are only stopping).
    pub(crate) fn wait(&mut self, until: Option<Instant>) -> Option<Result<ExitReason>> {
        assert!(self.in_run, "no run in progress");
        let shared = self.shared.clone();
        let mut state = shared.state();
        loop {
            if state.running == 0 {
                let outcome =
                    state.outcome.take().expect("vCPUs stop only once the run has an outcome");
                self.in_run = false;
                self.deadline = None;
                return Some(outcome);
            }
            let now = Instant::now();
            if self.deadline.is_some_and(|d| now >= d) {
                if state.outcome.is_none() {
                    state.outcome = Some(Ok(ExitReason::TimedOut));
                }
                shared.stop_all();
                self.deadline = None;
                continue;
            }
            let until = until.filter(|_| state.outcome.is_none());
            if until.is_some_and(|u| now >= u) {
                return None;
            }
            let wake = match (self.deadline, until) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            state = match wake {
                Some(w) => {
                    shared.parked.wait_timeout(state, w - now).unwrap_or_else(|e| e.into_inner()).0
                }
                None => shared.parked.wait(state).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    /// Ends the run in progress with [`ExitReason::Stopped`], unless it
    /// already has an outcome: every vCPU stops, and [`wait`](Vcpus::wait)
    /// returns soon. Unlike a stop request, it leaves nothing behind for the
    /// next run.
    pub(crate) fn stop(&mut self) {
        assert!(self.in_run, "no run in progress");
        let mut state = self.shared.state();
        if state.outcome.is_none() {
            state.outcome = Some(Ok(ExitReason::Stopped));
        }
        drop(state);
        self.shared.stop_all();
    }
}

impl<V: VcpuLoop> Drop for Vcpus<V> {
    fn drop(&mut self) {
        // A run nobody finished (its `Run` forgotten) ends first: vCPU
        // threads see `quit` only between runs.
        if self.in_run {
            self.stop();
            self.wait(None);
        }
        self.shared.state().quit = true;
        self.shared.start.notify_all();
        for thread in self.threads.drain(..) {
            // A vCPU thread catches the panics of its vCPU; nothing else in
            // it panics, and a drop must not.
            let _ = thread.join();
        }
    }
}

fn vcpu_thread<V: VcpuLoop>(
    id: u32,
    vcpu: Arc<Mutex<V>>,
    shared: Arc<Shared>,
    ready: mpsc::SyncSender<Result<()>>,
) {
    let target = lock(&vcpu).kick_target();
    let scope = VcpuThreadScope::enter(target);
    let _scope = match scope {
        Ok(scope) => scope,
        Err(e) => {
            // A closed channel means the receiver has gone.
            let _ = ready.send(Err(e));
            return;
        }
    };
    // Dropped before `_scope`: the thread is never kicked once it
    // unregisters.
    let _registration = shared.stop.register(_scope.kicker());
    // A closed channel means the receiver has gone.
    let _ = ready.send(Ok(()));
    drop(ready);

    let mut seen = 0;
    loop {
        {
            let mut state = shared.state();
            while !state.quit && state.generation == seen && state.jobs[id as usize].is_none() {
                state = shared.start.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            // Work between runs first: it is given only between runs, and its giver waits.
            if let Some(job) = state.jobs[id as usize].take() {
                drop(state);
                job();
                continue;
            }
            if state.quit {
                return;
            }
            seen = state.generation;
        }
        let ctl = RunControl { shared: &shared };
        let outcome = catch_unwind(AssertUnwindSafe(|| lock(&vcpu).run(&ctl)))
            .unwrap_or_else(|panic| Some(Err(panicked(id, &*panic))));
        if let Some(outcome) = outcome {
            shared.finish(outcome);
        }
        let mut state = shared.state();
        state.running -= 1;
        if state.running == 0 {
            shared.parked.notify_all();
        }
    }
}

fn panicked(id: u32, panic: &(dyn std::any::Any + Send)) -> Error {
    let message = panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("(no message)");
    Error::Hypervisor {
        op: "run a vCPU",
        source: std::io::Error::other(format!("vCPU {id} panicked: {message}")),
    }
}
