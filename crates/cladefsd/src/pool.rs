// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The threads that serve VM processes' requests, which every connection shares (TASK-34): as
//! many as requests run at once, up to a bound the host's processors set, not a set of threads per
//! connection. A thread idle for a while goes. Requests block: on the cell's disk, a page-in, a
//! guest's acknowledgement, an upload a durable commit waits for. None waits for a request queued
//! behind it, so a full pool delays requests, and deadlocks none. cladefs: and pools of their own
//! for the work every cell's flushes do behind it (`server::flush_behind`, TASK-92.49), as many
//! threads as do it at once, up to a bound, not one each.

#[cfg(not(madsim))]
use {
    std::collections::VecDeque,
    std::sync::{Arc, Condvar, Mutex},
    std::time::Duration,
};

/// A request to run, and what follows it.
pub(super) type Job = Box<dyn FnOnce() + Send>;

/// How long a thread waits for work before it goes.
#[cfg(not(madsim))]
const IDLE: Duration = Duration::from_secs(10);

/// The pool. See the module's docs.
pub(super) struct Pool {
    /// Its threads. cladefs: none under madsim, whose one thread runs its jobs as tasks of the
    /// simulated host's (doc-24 step 11).
    #[cfg(not(madsim))]
    threads: Arc<Threads>,
}

/// A pool's threads, and the jobs waiting for them.
#[cfg(not(madsim))]
struct Threads {
    state: Mutex<State>,
    work: Condvar,
    /// The most threads it runs.
    max: usize,
    /// Its threads' name.
    name: &'static str,
}

#[cfg(not(madsim))]
#[derive(Default)]
struct State {
    jobs: VecDeque<Job>,
    threads: usize,
    /// Those waiting for work.
    idle: usize,
}

impl Pool {
    /// A pool of up to `max` threads, named `name`.
    pub(super) fn new(name: &'static str, max: usize) -> Self {
        #[cfg(not(madsim))]
        return Self {
            threads: Arc::new(Threads { state: Mutex::default(), work: Condvar::new(), max, name }),
        };
        #[cfg(madsim)]
        {
            let _ = (name, max);
            Self {}
        }
    }

    /// A daemon's request pool, of up to 16 threads a processor, and 64 at least.
    pub(super) fn requests() -> Self {
        let cpus = std::thread::available_parallelism().map_or(4, |cpus| cpus.get());
        Pool::new("cladefsd reqs", (16 * cpus).max(64))
    }

    /// Runs `job` on a thread of the pool: an idle one, or a new one, unless it runs as many as it
    /// may already, when the job waits for one. Returns false if no worker could take it.
    pub(super) fn run(&self, job: Job) -> bool {
        // cladefs: under madsim, a task of the simulated host's: its jobs block on nothing but the
        // simulated disk, which is memory (doc-24 step 11).
        #[cfg(madsim)]
        {
            drop(tokio::spawn(async move { host_fs::blocking_async(job).await }));
            true
        }
        #[cfg(not(madsim))]
        self.threads.run(job)
    }

    /// cladefs: runs `work` on a thread of the pool, as [`Pool::run`] runs a job, and returns what it
    /// returns, once it has, holding no thread while it waits: none if it panicked or could not
    /// start. The tests' way to see what a job did (board 744, 2406).
    #[cfg(test)]
    pub(super) async fn call<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (done, returned) = tokio::sync::oneshot::channel();
        self.run(Box::new(move || {
            // Unheard if its caller gave up on it.
            let _ = done.send(work());
        }));
        returned.await.ok()
    }

    /// How many threads it runs now.
    #[cfg(test)]
    pub(super) fn threads(&self) -> usize {
        self.threads.state.lock().unwrap().threads
    }
}

#[cfg(not(madsim))]
impl Threads {
    /// Runs `job` as [`Pool::run`] does, on one of them.
    fn run(self: &Arc<Self>, job: Job) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.idle <= state.jobs.len() && state.threads < self.max {
            let worker = Arc::clone(self);
            // cladefs: the daemon's seam: a pool's threads, its jobs tasks under madsim (doc-24).
            match std::thread::Builder::new().name(self.name.into()).spawn(move || worker.work_on())
            {
                Ok(_) => state.threads += 1,
                Err(err) => {
                    log::error!("cladefsd: starting a thread, {}: {err}", self.name);
                    if state.threads == 0 {
                        // No worker can own this job. Dropping it closes its reply.
                        drop(state);
                        return false;
                    }
                }
            }
        }
        state.jobs.push_back(job);
        self.work.notify_one();
        true
    }

    /// A thread's work: the jobs, until it waits for one longer than [`IDLE`]. A job that panics
    /// fails alone: the thread goes on to the next, which a thread dead and counted would leave to
    /// none, every connection's requests waiting for good once all were (TASK-79.1).
    fn work_on(&self) {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some(job) = state.jobs.pop_front() {
                drop(state);
                if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
                    let what = (panic.downcast_ref::<&str>().copied())
                        .or_else(|| panic.downcast_ref::<String>().map(String::as_str));
                    log::error!("cladefsd: a job panicked, {}: {}", self.name, what.unwrap_or("?"));
                }
                state = self.state.lock().unwrap();
                continue;
            }
            state.idle += 1;
            let (woken, waited) = self.work.wait_timeout(state, IDLE).unwrap();
            state = woken;
            state.idle -= 1;
            if waited.timed_out() && state.jobs.is_empty() {
                state.threads -= 1;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A pool of its own, of up to `max` threads.
    fn pool(max: usize) -> &'static Pool {
        Box::leak(Box::new(Pool::new("cladefsd test", max)))
    }

    /// A job that panics leaves the pool its thread, which runs the next job (TASK-79.1). A pool
    /// whose thread died with it, counted still, runs none: this waits a minute for it, then fails.
    #[test]
    fn jobs_after_a_panicking_one_run() {
        let pool = pool(1);
        pool.run(Box::new(|| panic!("a request panicked, as a test's does")));
        let (ran, done) = std::sync::mpsc::channel();
        pool.run(Box::new(move || ran.send(()).unwrap()));
        let waited = done.recv_timeout(std::time::Duration::from_secs(60));
        assert_eq!(waited, Ok(()), "the job after a panicking one never ran");
        assert_eq!(pool.threads(), 1);
    }

    /// Jobs run at once up to the pool's bound, which no more threads than that serve.
    #[test]
    fn runs_jobs_on_threads_up_to_its_bound() {
        let pool = pool(4);
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(Mutex::new(released));
        let (running, ran) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        for _ in 0..8 {
            let (released, running, ran) = (released.clone(), running.clone(), ran.clone());
            pool.run(Box::new(move || {
                running.fetch_add(1, Ordering::SeqCst);
                released.lock().unwrap().recv().unwrap();
                running.fetch_sub(1, Ordering::SeqCst);
                ran.fetch_add(1, Ordering::SeqCst);
            }));
        }
        while running.load(Ordering::SeqCst) < 4 {
            std::thread::yield_now();
        }
        assert_eq!((pool.threads(), running.load(Ordering::SeqCst)), (4, 4));
        for _ in 0..8 {
            release.send(()).unwrap();
        }
        while ran.load(Ordering::SeqCst) < 8 {
            std::thread::yield_now();
        }
        assert_eq!(pool.threads(), 4);
    }

    /// cladefs: work called on a pool returns what it returns, on a thread of the pool's; or, if it
    /// panics, nothing (TASK-92.49).
    #[test]
    fn calls_return_what_their_work_does() {
        let pool = pool(1);
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let named =
            runtime.block_on(pool.call(|| std::thread::current().name().map(str::to_owned)));
        assert_eq!(named, Some(Some("cladefsd test".to_owned())));
        let panicked = runtime.block_on(pool.call(|| panic!("work panicked, as a test's does")));
        assert_eq!(panicked, None::<()>);
    }
}
