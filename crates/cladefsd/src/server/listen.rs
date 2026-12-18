// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Listening for VM processes and stopping listeners.

use super::*;

/// Serves the VM processes that connect to `listener` on `daemon`, for as long as it listens
/// ([`Listening::serve`]): the default tenant's ([`default_tenant_on`]). Their requests run on
/// threads every connection shares (`Daemon::pool`, TASK-34).
pub(crate) fn serve_on(daemon: &Arc<Daemon>, listener: UnixListener) {
    // Pass `listener` into `begin_with` and rebind after `accepting` so `listener` always closes
    // before `accepting` drops and wakes `drain_daemon`, on both rejected admission and every
    // early return (review 363 #2137, review 364 #2144).
    let Some((accepting, listener)) = daemon.accepting_work.begin_with(daemon, listener) else {
        return;
    };
    let listener = listener;
    let stop = match StopAccepting::once_made_on(daemon) {
        Ok(Some(stop)) => stop,
        Ok(None) => return,
        Err(err) => return log::error!("cladefsd: serving a VM socket: {err}: serving none"),
    };
    Listening::new(daemon, listener, stop, accepting).serve_default();
}

/// Tracks connections accepted by one scoped VM socket listener so teardown can signal them to
/// close and wait until every connection has dropped its [`Tenant`] and cells (board 17360).
#[cfg(not(madsim))]
pub(crate) struct ListenerConnections {
    pub(super) work: Arc<crate::drain::Work>,
    pub(super) closing: tokio::sync::watch::Sender<bool>,
}

#[cfg(not(madsim))]
impl ListenerConnections {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            work: Arc::new(crate::drain::Work::new()),
            closing: tokio::sync::watch::channel(false).0,
        })
    }

    /// Signals every connection accepted on this listener to close and waits until all of them
    /// have finished tearing down and dropped their [`Tenant`] references.
    pub(crate) async fn close_and_drain(&self) {
        self.closing.send_replace(true);
        self.work.done().await;
    }

    pub(super) fn track(&self) -> (crate::drain::Doing, tokio::sync::watch::Receiver<bool>) {
        (self.work.track(), self.closing.subscribe())
    }
}

/// The socket closes before its lock is released and before the drain guard wakes the daemon.
pub(crate) struct Listening<'a, L = ()> {
    daemon: &'a Arc<Daemon>,
    listener: UnixListener,
    lock: L,
    stop: Arc<StopAccepting>,
    accepting_work: crate::drain::Doing,
    peer_pid: Option<u32>,
    #[cfg(not(madsim))]
    connections: Option<Arc<ListenerConnections>>,
}

impl<'a> Listening<'a> {
    pub(crate) fn new(
        daemon: &'a Arc<Daemon>,
        listener: UnixListener,
        stop: Arc<StopAccepting>,
        accepting_work: crate::drain::Doing,
    ) -> Self {
        Self {
            daemon,
            listener,
            lock: (),
            stop,
            accepting_work,
            peer_pid: None,
            #[cfg(not(madsim))]
            connections: None,
        }
    }

    pub(crate) fn with_lock<L>(self, lock: L) -> Listening<'a, L> {
        Listening {
            daemon: self.daemon,
            listener: self.listener,
            lock,
            stop: self.stop,
            accepting_work: self.accepting_work,
            peer_pid: self.peer_pid,
            #[cfg(not(madsim))]
            connections: self.connections,
        }
    }

    /// Restrict the connecting process and track accepted connections for scoped teardown.
    #[cfg(not(madsim))]
    pub(crate) fn scoped(
        mut self,
        peer_pid: Option<u32>,
        connections: Arc<ListenerConnections>,
    ) -> Self {
        self.peer_pid = peer_pid;
        self.connections = Some(connections);
        self
    }
}

/// Serves the VM processes that connect to `listener` on the process's default daemon
/// ([`serve_on`]).
#[cfg(not(madsim))]
pub fn serve(listener: UnixListener) {
    serve_on(Daemon::process(), listener);
}

/// Serves the VM processes of `tenant` that connect to `listener` on the process's default daemon
/// ([`Listening::serve_tenant`]).
#[cfg(not(madsim))]
pub fn serve_tenant(listener: UnixListener, tenant: Arc<Tenant>) {
    let daemon = Arc::clone(&tenant.daemon);
    let Some((accepting, listener)) = daemon.accepting_work.begin_with(&daemon, listener) else {
        return;
    };
    // Close `listener` before dropping `accepting` on every early return (review 363 #2137, #2144).
    let listener = listener;
    match StopAccepting::once_made_on(&daemon) {
        Ok(Some(stop)) => Listening::new(&daemon, listener, stop, accepting).serve_tenant(tenant),
        Ok(None) => {}
        Err(err) => log::error!("cladefsd: serving a tenant's VM socket: {err}: serving none"),
    }
}

/// cladefs: how many mappings the host lets a process make, which the reply to an `OPEN` tells the
/// VM process ([`Opened`]), as it can't read it in a jail without /proc (TASK-172): Linux's
/// default, said, if this process can't either.
pub(super) fn max_map_count() -> Option<u64> {
    #[cfg(test)]
    if let Some(&given) = MAX_MAP_COUNT_GIVEN.get() {
        return Some(given);
    }
    cladefs_core::pages::max_map_count().unwrap_or_else(|err| {
        let default = cladefs_core::pages::DEFAULT_MAX_MAP_COUNT;
        log::warn!("cladefsd: the host's vm.max_map_count: {err}: telling VM processes {default}");
        Some(default)
    })
}

/// cladefs: what the daemon tells VM processes of the host's mappings in a test, in place of the
/// host's ([`max_map_count`]).
#[cfg(test)]
pub(crate) static MAX_MAP_COUNT_GIVEN: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// cladefs: how long an accept that failed waits to be tried again, as files close (TASK-79.35).
pub(crate) const ACCEPT_AGAIN: std::time::Duration = std::time::Duration::from_millis(50);

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn stream_peer_pid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    let pid = crate::peer_cred::pid(stream, crate::peer_cred::Length::Kernel)?;
    u32::try_from(pid).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn stream_peer_pid(_stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
}

impl<L> Listening<'_, L> {
    pub(crate) fn serve_default(self) {
        let _serving = crate::Serving::begin(self.daemon);
        let serving = Arc::clone(self.daemon);
        self.serve(move || default_tenant_on(&serving));
    }

    pub(crate) fn serve_tenant(self, tenant: Arc<Tenant>) {
        self.serve(move || Ok(tenant.clone()));
    }

    fn serve(self, tenant: impl Fn() -> Result<Arc<Tenant>, Errno>) {
        let Self {
            daemon,
            listener,
            lock,
            stop,
            accepting_work,
            peer_pid,
            #[cfg(not(madsim))]
            connections,
        } = self;
        // As in the original argument order, drop the tenant before its connection tracker.
        let get_tenant = tenant;
        // Keep drop order `_accepting` -> `listener` -> `_lock` -> `_accepting_work`: `_accepting`
        // removes the raw fd from `daemon.accepting` while `listener` is still open, `listener` then
        // closes the listening socket, `_lock` releases the daemon socket's `.lock` flock, and
        // `_accepting_work` finally wakes `drain_daemon` (board 15191, review 495 #3114).
        let _accepting_work = accepting_work;
        let _lock = lock;
        let listener = listener;
        // cladefs: until the daemon drains, which stops it (TASK-141.4); dropped before it.
        let _accepting = Accepting::new(daemon, &listener, &stop);
        if let Err(err) = listener.set_nonblocking(true) {
            return log::error!("cladefsd: serving a VM socket: {err}: serving none");
        }
        let mut failing = false;
        loop {
            match stop.accepting(&listener) {
                Ok(true) => {}
                Ok(false) => return,
                Err(err) => {
                    log::error!(
                        "cladefsd: waiting for a VM process's connection: {err}: serving none"
                    );
                    return;
                }
            }
            if stop.is_stopped() {
                return;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    failing = false;
                    if let Some(expected_pid) = peer_pid {
                        match stream_peer_pid(&stream) {
                            Ok(actual) if actual == expected_pid => {}
                            Ok(actual) => {
                                log::warn!(
                                    "cladefsd: refusing VM socket connection from unexpected pid \
                                     {actual} (expected {expected_pid})"
                                );
                                continue;
                            }
                            Err(err) => {
                                log::warn!(
                                    "cladefsd: refusing VM socket connection without verifiable peer \
                                     pid (expected {expected_pid}): {err}"
                                );
                                continue;
                            }
                        }
                    }
                    if let Ok(tenant) = get_tenant() {
                        #[cfg(not(madsim))]
                        {
                            let scoped_conn = connections.as_ref().map(|c| c.track());
                            drop(start_connection_scoped(
                                stream.into(),
                                tenant,
                                Connector::Socket,
                                scoped_conn,
                            ));
                        }
                        #[cfg(madsim)]
                        drop(start_connection(stream.into(), tenant, Connector::Socket));
                    }
                }
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) => return,
                // Another descriptor's accept took it, or none was there: waited for again unless
                // stopped (board 15746).
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if stop.is_stopped() {
                        return;
                    }
                }
                // That connection's, gone before it was accepted.
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionAborted => {}
                Err(err) => {
                    if stop.is_stopped() {
                        return;
                    }
                    if !failing {
                        log::error!(
                            "cladefsd: accepting a VM process's connection: {err}: trying again"
                        );
                        failing = true;
                    }
                    std::thread::sleep(ACCEPT_AGAIN);
                }
            }
            if stop.is_stopped() {
                return;
            }
        }
    }
}

/// cladefs: a listener served on `daemon` (VM socket or HTTP listener, board 16769), in
/// `daemon.accepting` until dropped, before the listener is: stopped at once if the daemon drains,
/// as it may have as it came.
pub(crate) struct Accepting {
    pub(super) daemon: Arc<Daemon>,
    pub(super) fd: std::os::fd::RawFd,
}

impl Accepting {
    pub(crate) fn new(
        daemon: &Arc<Daemon>,
        listener: &impl std::os::fd::AsFd,
        stop: &Arc<StopAccepting>,
    ) -> Self {
        use std::os::fd::AsRawFd;
        let mut accepting = daemon.accepting.lock().unwrap();
        if crate::drain::draining(daemon) {
            stop.stop(listener.as_fd());
        }
        let fd = listener.as_fd().as_raw_fd();
        accepting.push((fd, Arc::clone(stop)));
        Self { daemon: Arc::clone(daemon), fd }
    }
}

impl Drop for Accepting {
    fn drop(&mut self) {
        self.daemon.accepting.lock().unwrap().retain(|(fd, _)| *fd != self.fd);
    }
}

/// cladefs: has every VM socket served on `daemon` take no more connections, as the daemon drains
/// (TASK-141.4): their accepts stopped ([`StopAccepting`]), and connecting refused.
pub(crate) fn stop_accepting(daemon: &Daemon) {
    for (fd, stop) in daemon.accepting.lock().unwrap().iter() {
        // SAFETY: Its listener lives while it is there: its `Accepting` takes it out first.
        stop.stop(unsafe { std::os::fd::BorrowedFd::borrow_raw(*fd) });
    }
}

/// Stops the single VM socket listener associated with `stop` on `daemon`, shutting down its
/// registered descriptor if already accepting and always waking its stop pipe (review 362 #2129).
pub(crate) fn stop_listener(daemon: &Daemon, stop: &Arc<StopAccepting>) {
    let accepting = daemon.accepting.lock().unwrap();
    let mut stopped = false;
    for (fd, entry_stop) in accepting.iter() {
        if Arc::ptr_eq(entry_stop, stop) {
            // SAFETY: Its listener lives while it is in `daemon.accepting` under the lock.
            stop.stop(unsafe { std::os::fd::BorrowedFd::borrow_raw(*fd) });
            stopped = true;
        }
    }
    if !stopped {
        stop.wake();
    }
}

/// cladefs: what stops a VM socket's accepts ([`Listening::serve`]), as a tenant's grant is revoked
/// and the daemon drains: its listener shut down, which on Linux fails every accept of it
/// (`EINVAL`) and refuses a connection at once; and a pipe written, which the accepting thread
/// waits on beside the listener, which wakes it on macOS too, whose `shutdown(2)` of a listener
/// does nothing (`ENOTCONN`): the thread returns, its listener closed, and a connection refused
/// then (board 13065).
pub(crate) struct StopAccepting {
    /// Set before the stop pipe is written or the listener is shut down so the accepting thread
    /// exits immediately rather than racing `shutdown(2)`'s `POLLHUP` against `accept(2)`
    /// (board 15746).
    pub(super) stopping: AtomicBool,
    /// Condvar notified on [`Self::wake`] so backoff pauses (`Self::pause`) wake immediately on
    /// drain without needing any file descriptors or `poll(2)` (review 931 #5393).
    pub(super) stopped_wait: (Mutex<bool>, std::sync::Condvar),
    /// Optional one-shot wake callback invoked when [`Self::wake`] fires (e.g. to wake HTTP
    /// `Slots::take` waiters on drain; review 928 #5383).
    pub(super) on_wake: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The pipe's ends: readable once stopped.
    pub(super) stopped: std::os::fd::OwnedFd,
    pub(super) stop: std::os::fd::OwnedFd,
}

impl StopAccepting {
    /// A stop, not said yet, for a listener about to be served on `daemon`: made once descriptors
    /// are to be had, as its accepts are tried again until they are (TASK-79.35), returning
    /// `Ok(None)` if `daemon` begins draining while waiting (review 362 #2131).
    pub(crate) fn once_made_on(daemon: &Daemon) -> std::io::Result<Option<Arc<Self>>> {
        let mut failing = false;
        loop {
            if crate::drain::draining(daemon) {
                return Ok(None);
            }
            match Self::new() {
                Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    if !failing {
                        log::error!("cladefsd: serving a VM socket: {err}: trying again");
                        failing = true;
                    }
                    std::thread::sleep(ACCEPT_AGAIN);
                }
                Ok(stop) => return Ok(Some(stop)),
                Err(err) => return Err(err),
            }
        }
    }

    /// A stop, not said yet.
    pub(crate) fn new() -> std::io::Result<Arc<Self>> {
        use std::os::fd::FromRawFd;
        let mut ends = [0; 2];
        // SAFETY: Makes a pipe, its two descriptors written into `ends`: close-on-exec as they are
        // made on Linux, so that no VM process started meanwhile inherits them.
        #[cfg(target_os = "linux")]
        let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) };
        // SAFETY: As above; macOS has no pipe2, so close-on-exec set below, a moment after.
        #[cfg(not(target_os = "linux"))]
        let made = unsafe { libc::pipe(ends.as_mut_ptr()) };
        if made != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: Just made, and owned here.
        let (stopped, stop) = unsafe {
            (std::os::fd::OwnedFd::from_raw_fd(ends[0]), std::os::fd::OwnedFd::from_raw_fd(ends[1]))
        };
        #[cfg(not(target_os = "linux"))]
        for end in &ends {
            // SAFETY: Sets a flag of a descriptor just made, owned above.
            if unsafe { libc::fcntl(*end, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(Arc::new(Self {
            stopping: AtomicBool::new(false),
            stopped_wait: (Mutex::new(false), std::sync::Condvar::new()),
            on_wake: Mutex::new(None),
            stopped,
            stop,
        }))
    }

    /// Registers a one-shot callback to run as soon as [`Self::wake`] fires (or immediately if
    /// already stopped; review 928 #5383).
    pub(crate) fn on_wake(&self, f: impl FnOnce() + Send + 'static) {
        let mut slot = self.on_wake.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.is_stopped() {
            drop(slot);
            f();
        } else {
            *slot = Some(Box::new(f));
        }
    }

    /// Whether this listener has been asked to stop accepting connections.
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Waits up to `dur` unless [`Self::wake`] stops this listener, returning `true` if still
    /// running and `false` once stopped. Uses a condvar so transient `poll(2)` / descriptor-limit
    /// errors can back off without needing any file descriptors (review 931 #5393).
    pub(crate) fn pause(&self, dur: std::time::Duration) -> bool {
        if self.is_stopped() {
            return false;
        }
        let (lock, cv) = &self.stopped_wait;
        let guard = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (guard, _) = cv
            .wait_timeout_while(guard, dur, |stopped| !*stopped)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !*guard && !self.is_stopped()
    }

    /// Wakes the accepting thread's stop pipe without shutting down a descriptor directly.
    pub(super) fn wake(&self) {
        use std::os::fd::AsRawFd;
        self.stopping.store(true, Ordering::Release);
        {
            let (lock, cv) = &self.stopped_wait;
            let mut stopped = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *stopped = true;
            cv.notify_all();
        }
        if let Some(f) =
            self.on_wake.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            f();
        }
        // SAFETY: Writes a byte to the pipe's end this owns. Full, it was written before: stopped.
        if unsafe { libc::write(self.stop.as_raw_fd(), [1u8].as_ptr().cast(), 1) } < 0 {
            let err = std::io::Error::last_os_error();
            log::warn!("cladefsd: stopping a VM socket's accepts: {err}");
        }
    }

    /// Stops the accepts of `listener`, a descriptor of the socket they accept on.
    pub(crate) fn stop(&self, listener: std::os::fd::BorrowedFd<'_>) {
        // Wake first (setting `stopping` and writing the stop pipe) before `shutdown(2)` so Linux
        // `af_unix` `POLLHUP` cannot wake `poll(2)` while the stop signal is still unseen
        // (board 15746).
        self.wake();
        crate::shut_down(listener);
    }

    /// Waits until `listener` has a connection to accept: `true`; or until stopped or shut down:
    /// `false`.
    pub(crate) fn accepting(&self, listener: &impl std::os::fd::AsFd) -> std::io::Result<bool> {
        use std::os::fd::AsRawFd;
        if self.is_stopped() {
            return Ok(false);
        }
        let mut polled = [
            libc::pollfd { fd: listener.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: self.stopped.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        loop {
            // SAFETY: Polls descriptors the caller and this keep open, until one is ready.
            if unsafe { libc::poll(polled.as_mut_ptr(), 2, -1) } >= 0 {
                let listener_closed =
                    (polled[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
                return Ok(!self.is_stopped() && polled[1].revents == 0 && !listener_closed);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
            if self.is_stopped() {
                return Ok(false);
            }
        }
    }
}
