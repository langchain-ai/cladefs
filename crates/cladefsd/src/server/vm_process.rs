// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! VM process acknowledgements, liveness and quarantine.

use super::*;

/// The stage operations a VM process has acknowledged: as it makes them in order, all up to the
/// last.
#[derive(Default)]
pub(super) struct Acks {
    pub(super) state: Mutex<AckState>,
    /// cladefs: told as an acknowledgement comes, or the VM process goes ([`Acks::made_taking`]).
    pub(super) made: event_listener::Event,
}

#[derive(Default)]
pub(super) struct AckState {
    /// The last stage operation sent.
    pub(super) sent: u64,
    /// cladefs: the last sent that takes access to pages away, which the VM process may reach until
    /// it has made it (TASK-79.9).
    pub(super) last_taking: u64,
    /// The last acknowledged.
    pub(super) acked: u64,
    /// The VM process is gone, and nothing it acknowledges is waited for.
    pub(super) closed: bool,
    /// cladefs: the VM process is wedged: killed, it has not exited ([`Peer::gone`], board 8535).
    pub(super) wedged: bool,
    /// cladefs: what is kept until stage operations are acknowledged ([`Acks::park`]), by their
    /// IDs: what an acknowledgement lets go of taken off at once, however
    /// much waits for those after it.
    pub(super) kept: std::collections::BTreeMap<u64, Vec<Arc<Parked>>>,
    /// cladefs: what the watchdog found unacknowledged ([`Acks::unanswered`]).
    pub(super) watched: Option<Watched>,
}

impl AckState {
    /// The ID of the next stage operation, which takes access to pages away if `taking`.
    pub(super) fn next(&mut self, taking: bool) -> u64 {
        self.sent += 1;
        if taking {
            self.last_taking = self.sent;
        }
        self.sent
    }
}

/// cladefs: how the watchdog last found a VM process with stage operations taking access away
/// unacknowledged.
pub(super) struct Watched {
    /// The last acknowledged then, and when the watchdog first found it the last.
    pub(super) acked: u64,
    pub(super) answered: std::time::Instant,
    /// The last sent taking access away when the watchdog looked after the one before it was
    /// acknowledged, and when that was ([`Acks::behind`]).
    pub(super) id: u64,
    pub(super) since: std::time::Instant,
    /// The last acknowledged as the window its pace is measured over began, and when
    /// ([`Acks::pace`], TASK-249).
    pub(super) paced: u64,
    pub(super) paced_at: std::time::Instant,
    /// The operations it acknowledged over the last whole window of [`BEHIND`]: none until one
    /// ended.
    pub(super) pace: Option<u64>,
}

impl Acks {
    /// The ID of `op`, the next stage operation sent, which the caller queues to send before it
    /// gives another ([`VmProcessStage::send_now`]).
    pub(super) fn sent(&self, op: &StageOp) -> u64 {
        self.state.lock().unwrap().next(op.taking())
    }

    /// The VM process made stage operation `id`, and those before it; or, `id` past the last sent,
    /// the last sent, as it can't have (board 8463): `acked` never passes `sent`, which the rest
    /// of the quarantine and the watchdog take it for.
    pub(super) fn acked(&self, id: u64) -> Result<(), u64> {
        let released = {
            let mut state = self.state.lock().unwrap();
            if id > state.sent {
                return Err(state.sent);
            }
            state.acked = state.acked.max(id);
            let after = state.acked.saturating_add(1);
            let kept = state.kept.split_off(&after);
            std::mem::replace(&mut state.kept, kept)
        };
        // What the VM process no longer reaches, dropped without holding the lock.
        drop(released);
        self.made.notify(usize::MAX);
        Ok(())
    }

    /// cladefs: waits until the VM process has made the stage operations sent it so far that take
    /// access to pages away, or is gone: what a guest's `MAP` or `UNMAP` over its stream waits for
    /// before its answer (`F_STREAM_WINDOW`), which, on another socket than the VM process's, may
    /// reach the guest before it made them, the guest then reading what was there before (cladefs
    /// hotbed review 225). On its queues, its answer comes after them on the VM process's socket.
    pub(crate) async fn made_taking(&self) {
        let target = self.state.lock().unwrap().last_taking;
        loop {
            let made = self.made.listen();
            {
                let state = self.state.lock().unwrap();
                if state.acked >= target || state.closed {
                    return;
                }
            }
            made.await;
        }
    }

    /// cladefs: keeps `pages`, freed, until the VM process has made the stage operations sent it so
    /// far that take access to pages away, any of which may have been of them (TASK-79.9). Held
    /// for a wedged VM process, if it is one (board 8535).
    pub(super) fn park(&self, pages: &Arc<Parked>) {
        let mut state = self.state.lock().unwrap();
        if state.acked < state.last_taking && !state.closed {
            if state.wedged {
                pages.wedged();
            }
            let id = state.last_taking;
            state.kept.entry(id).or_default().push(pages.clone());
        }
    }

    /// cladefs: the VM process is wedged (board 8535): what is kept for it, and kept from now on,
    /// is held for it, which comes back only once it exits, if ever ([`Parked::wedged`]). The
    /// bytes kept for it.
    pub(super) fn wedged(&self) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.wedged = true;
        let pages: u64 = (state.kept.values().flatten())
            .map(|parked| {
                parked.wedged();
                parked.pages()
            })
            .sum();
        pages * cladefs_core::pages::page_size()
    }

    /// cladefs: whether the VM process has left an operation taking access away unacknowledged.
    pub(super) fn unacknowledged(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.acked < state.last_taking
    }

    /// cladefs: how long, as of `now`, the VM process has acknowledged nothing with an operation
    /// taking access away unacknowledged, as the watchdog looks every so often (TASK-79.9): since
    /// it first found that so, or none. A backlog it works through is no silence: a burst of tens
    /// of thousands takes seconds, where each of them takes its time on a slow host (TASK-148).
    pub(super) fn unanswered(&self, now: std::time::Instant) -> std::time::Duration {
        let mut state = self.state.lock().unwrap();
        if state.closed || state.acked >= state.last_taking {
            state.watched = None;
            return std::time::Duration::ZERO;
        }
        let (acked, id) = (state.acked, state.last_taking);
        let watched = state.watched.get_or_insert(Watched {
            acked,
            answered: now,
            id,
            since: now,
            paced: acked,
            paced_at: now,
            pace: None,
        });
        if watched.acked != acked {
            watched.acked = acked;
            watched.answered = now;
        }
        if acked >= watched.id {
            watched.id = id;
            watched.since = now;
        }
        now.saturating_duration_since(watched.answered)
    }

    /// cladefs: how long, as of `now`, the operation taking access away that the watchdog is
    /// waiting for has been unacknowledged, whatever was acknowledged meanwhile, as of its last
    /// look ([`Acks::unanswered`]): an acknowledgement every so often holds nothing for ever
    /// (TASK-148).
    pub(super) fn behind(&self, now: std::time::Instant) -> std::time::Duration {
        let state = self.state.lock().unwrap();
        let since = state.watched.as_ref().map(|watched| watched.since);
        since.map_or(std::time::Duration::ZERO, |since| now.saturating_duration_since(since))
    }

    /// cladefs: how many operations the VM process acknowledged over the last whole window of
    /// [`BEHIND`] since the watchdog found it with operations taking access away unacknowledged
    /// ([`Acks::unanswered`]), as of `now`, a window ending as the first look after it does: none
    /// until one ended, or with nothing unacknowledged (TASK-249). With how many it has yet to
    /// acknowledge to have made the last taking access away.
    pub(super) fn pace(&self, now: std::time::Instant) -> (u64, Option<u64>) {
        let mut state = self.state.lock().unwrap();
        let acked = state.acked;
        let backlog = state.last_taking.saturating_sub(acked);
        let Some(watched) = state.watched.as_mut() else { return (backlog, None) };
        if now.saturating_duration_since(watched.paced_at) >= BEHIND {
            watched.pace = Some(acked - watched.paced);
            (watched.paced, watched.paced_at) = (acked, now);
        }
        (backlog, watched.pace)
    }

    /// cladefs: what the watchdog finds of the VM process's acknowledgements as it looks, at `now`:
    /// [`Acks::unanswered`], then [`Acks::pace`] and [`Acks::behind`], which go by what that found.
    pub(super) fn look(&self, now: std::time::Instant) -> Silence {
        let silent = self.unanswered(now);
        let (backlog, pace) = self.pace(now);
        Silence { silent, behind: self.behind(now), backlog, pace }
    }

    pub(super) fn close(&self) {
        let kept = {
            let mut state = self.state.lock().unwrap();
            state.closed = true;
            std::mem::take(&mut state.kept)
        };
        drop(kept);
        self.made.notify(usize::MAX);
    }
}

/// cladefs: what the watchdog found of a VM process's acknowledgements as it looked
/// ([`Acks::look`]): how long it has acknowledged nothing ([`Acks::unanswered`]), how long the
/// operation it waits for has been unacknowledged ([`Acks::behind`]), and how many operations it
/// has yet to acknowledge and acknowledged over the last window ([`Acks::pace`]). Said as the
/// daemon lets one go, it tells the two limits apart: one that stopped, and one behind that makes
/// no headway (TASK-136.1, TASK-249).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Silence {
    pub(super) silent: std::time::Duration,
    pub(super) behind: std::time::Duration,
    pub(super) backlog: u64,
    pub(super) pace: Option<u64>,
}

impl Silence {
    /// Whether it is past [`UNRESPONSIVE`] silent, or past [`BEHIND`] behind at a pace that would
    /// not catch up within [`CATCHING_UP`]: the VM process is to be let go. One behind that
    /// acknowledges as fast as a slow host lets it, however long it has been behind, catches up
    /// within that, and is kept (TASK-249): a cap on how long it may be behind let go of VMs
    /// acknowledging thousands of operations a second, under a load that kept them behind for
    /// 100 s.
    pub(super) fn unresponsive(self) -> bool {
        self.silent >= UNRESPONSIVE || (self.behind >= BEHIND && !self.catching_up())
    }

    /// Whether, at the pace it acknowledged over the last window of [`BEHIND`], it clears its
    /// backlog within [`CATCHING_UP`]: so too with no window ended yet.
    pub(super) fn catching_up(self) -> bool {
        self.pace.is_none_or(|pace| {
            u128::from(self.backlog) * BEHIND.as_millis()
                <= u128::from(pace) * CATCHING_UP.as_millis()
        })
    }
}

impl std::fmt::Display for Silence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { silent, behind, backlog, pace } = self;
        write!(f, "silent for {silent:?} (of {UNRESPONSIVE:?} allowed), behind for {behind:?}: ")?;
        write!(f, "{backlog} operations unacknowledged, ")?;
        match pace {
            Some(pace) => write!(f, "{pace} acknowledged in the last {BEHIND:?}")?,
            None => write!(f, "no pace measured yet")?,
        }
        write!(f, " (a pace clearing them within {CATCHING_UP:?} allowed)")
    }
}

/// cladefs: how long a VM process with a stage operation that takes access to pages away
/// unacknowledged may acknowledge nothing before the daemon takes it to have stopped answering,
/// and lets it go ([`Peer::let_go`], TASK-79.9): long past what making one takes, and well within
/// what an allocation waits for the pages freed meanwhile, which wait for it, before it fails.
pub(crate) const UNRESPONSIVE: std::time::Duration = std::time::Duration::from_secs(5);

/// cladefs: how long a VM process that goes on acknowledging may be behind, over a backlog of stage
/// operations, before the daemon looks at its pace (TASK-148, TASK-249): long past the seconds a
/// burst of tens of thousands takes on a slow host, where each acknowledgement frees what it
/// waited for. Its pace is measured over windows as long.
pub(super) const BEHIND: std::time::Duration = std::time::Duration::from_secs(60);

/// cladefs: how long a VM process behind for [`BEHIND`] may take to clear its backlog, at the pace
/// it acknowledged over the last [`BEHIND`], before the daemon lets it go (TASK-249): what keeps
/// one acknowledging just often enough not to be silent from holding every page freed for hours, as
/// one acknowledging an operation a second, tens of thousands behind, would. Every page freed
/// meanwhile waits for it, so not much longer. A VM process acknowledging thousands a second
/// catches up within it from any backlog the daemon queues, being let go only once it stalls.
pub(super) const CATCHING_UP: std::time::Duration = std::time::Duration::from_secs(600);

/// cladefs: how long a VM process whose connection went, and that may still reach pages, has to
/// exit, as one exiting does just after its connection goes, before the daemon lets it go
/// ([`Peer::gone`], TASK-79.100): long past what the rest of an exit takes.
pub(super) const EXITING: std::time::Duration = std::time::Duration::from_secs(5);

/// cladefs: how long draining a connection waits for a responsive peer to acknowledge unmapping
/// its DAX window before shutting the socket down and falling back to [`Peer::gone`] (board
/// 16949): a healthy process answers in under a millisecond; a wedged one falls through promptly.
pub(super) const DRAIN_UNMAP: std::time::Duration = std::time::Duration::from_secs(2);

/// cladefs: how often the watchdog looks for VM processes that stopped answering ([`watch`]).
pub(super) const WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// cladefs: a connection's VM process, as the daemon depends on it (TASK-79.9): the stage
/// operations it acknowledges, which the pages it may reach wait for, freed ([`quarantine`]); and
/// the process itself, which the daemon lets go once it has acknowledged none for
/// [`UNRESPONSIVE`], or stayed behind for [`BEHIND`] at a pace that would not catch up within
/// [`CATCHING_UP`] ([`watch`]): its connection shut down, it is killed as the connection goes,
/// which waits for it to have exited, its mappings of the window gone, before the pages it may
/// reach go back ([`Peer::gone`]). So too one that closes its connection and lives on, reaching
/// pages still (TASK-79.100). One the daemon could not kill it refuses as it connects
/// ([`Peer::connected`]): let go, it would map pages the daemon gives others; kept, every page
/// freed would wait for it.
pub(crate) struct Peer {
    /// Weak reference back to the owning daemon so `Daemon.vm_peers: Vec<Arc<Peer>>` never forms a
    /// strong reference cycle if a simulated node or connection task is killed before `Peer::forget`.
    pub(super) daemon: Weak<Daemon>,
    /// What the runs staged to it know it by (`slabs::PartSlab::stage_to`): the quarantine of each
    /// waits for the VM processes it was staged to alone (doc-26). Never another's.
    pub(super) id: cladefs_core::slabs::VmProcessId,
    pub(super) acks: Arc<Acks>,
    pub(super) sender: Arc<AsyncSender>,
    /// Its process: none if it is this one, as tests' are, whose code the daemon's own is.
    pub(super) process: Option<VmProcess>,
    /// Whether the daemon let it go ([`Peer::let_go`]).
    pub(super) let_go: AtomicBool,
    /// The bytes a reply to `MAPPINGS` of its window takes at most, once it has one (TASK-79.43):
    /// a mapping a page of it ([`Peer::credit`]).
    pub(super) mappings: std::sync::atomic::AtomicU64,
    /// cladefs: its tenant's ID, which what is said of it names.
    pub(super) tenant: u64,
}

// Process-wide quarantine dispatch across live daemons (`VmProcessId` is unique in the process).
pub(super) static DAEMONS: Mutex<Vec<Weak<Daemon>>> = Mutex::new(Vec::new());

/// Registers `daemon` for process-wide slab quarantine dispatch (`quarantine`).
pub(crate) fn register_daemon(daemon: &Arc<Daemon>) {
    let mut daemons = DAEMONS.lock().unwrap();
    daemons.retain(|entry| entry.strong_count() > 0);
    daemons.push(Arc::downgrade(daemon));
}

impl Drop for Peer {
    /// Gone: the runs staged to it forget it ([`crate::slabs::VmProcessId::gone`]), as it has
    /// exited, its mappings with it, once its connection is forgotten ([`Peer::gone`]).
    fn drop(&mut self) {
        self.id.gone();
    }
}

impl Peer {
    /// The VM process at the other end of `stream`, which `sender` sends to, among those
    /// connected to `daemon`, until [`Peer::forget`]; with the quarantine of the pages freed that
    /// it, or another, may reach, and the watchdog, started first. An error if the daemon may not
    /// kill it, as it would once it stopped answering: its process unknown, or the daemon not
    /// allowed to signal it, as one of another user is unless the daemon has `CAP_KILL`.
    pub(super) fn connected(
        daemon: &Arc<Daemon>,
        stream: &crate::wire::Stream,
        connector: Connector,
        sender: Arc<AsyncSender>,
        tenant: u64,
    ) -> std::io::Result<Arc<Self>> {
        daemon.watching_vm_peers.call_once(|| {
            // cladefs: physical memory's quarantine is the process's, given once, whichever
            // simulated host is first (TASK-685.14); the watchdog is each daemon's.
            // Process-wide registration for slabs::quarantine_with.
            static QUARANTINED: std::sync::Once = std::sync::Once::new();
            QUARANTINED.call_once(|| cladefs_core::slabs::quarantine_with(quarantine));
            // cladefs: supervised, its panic aborting the daemon (board 9414): VM processes that
            // stopped answering would be let go never again, holding the pages freed for good.
            daemon.spawn(crate::run::supervising(WATCHDOG, watch(Arc::downgrade(daemon))));
        });
        let process = match connector {
            Connector::Socket => peer_process(stream)?,
            #[cfg(not(madsim))]
            Connector::Child(child) => Some(VmProcess::child(child)?),
        };
        if let Some(process) = &process {
            // Signal 0, which checks the right to signal it, and sends nothing.
            process.signal(0).map_err(|err| {
                std::io::Error::new(err.kind(), format!("the daemon may not kill it: {err}"))
            })?;
        }
        let peer = Arc::new(Self {
            daemon: Arc::downgrade(daemon),
            id: cladefs_core::slabs::VmProcessId::connected(),
            acks: Arc::default(),
            sender,
            process,
            let_go: AtomicBool::new(false),
            mappings: Default::default(),
            tenant,
        });
        daemon.vm_peers.lock().unwrap().push(peer.clone());
        Ok(peer)
    }

    /// What of what it sends past what it was answered the daemon holds at most (TASK-79.16): its
    /// requests' stream data, as the protocol bounds it ([`MAX_STREAM_BYTES`]), and what the
    /// daemon queued for it besides ([`QUEUED_CREDIT`]), its window's mappings among them, as many
    /// as the window may have ([`Peer::set_window`]): its credit.
    pub(super) fn credit(&self) -> u64 {
        MAX_STREAM_BYTES + QUEUED_CREDIT + self.mappings.load(Ordering::Acquire)
    }

    /// Its window is of `size` bytes, whose mappings — a logical block each, capped at
    /// [`cladefs_core::protocol::MAX_WINDOW_MAPPINGS`] — a reply to `MAPPINGS` holds (TASK-79.43,
    /// board 19254).
    pub(super) fn set_window(&self, size: u64) {
        assert!(size <= MAX_WINDOW, "a window past the most the daemon gives credit for");
        let blocks =
            cladefs_core::protocol::max_window_mappings_for(size, cladefs_core::dax::map_unit());
        let mappings = blocks * MAPPING_BYTES;
        self.mappings.store(mappings, Ordering::Release);
    }

    /// Its connection is gone: no page waits for it from now on.
    pub(super) fn forget(self: &Arc<Self>) {
        let Some(daemon) = self.daemon.upgrade() else { return };
        let forgotten: Vec<_> = daemon
            .vm_peers
            .lock()
            .unwrap()
            .extract_if(.., |peer| Arc::ptr_eq(peer, self))
            .collect();
        // Dropped without holding the lock, as what it frees may be quarantined.
        drop(forgotten);
    }

    /// Lets it go, `why`: shuts its connection down, whose going kills it ([`Peer::gone`]).
    pub(super) fn let_go(&self, why: std::fmt::Arguments<'_>) {
        if !self.let_go.swap(true, Ordering::AcqRel) {
            log::error!("cladefsd: letting a VM process go, as it {why}");
            self.sender.shutdown();
        }
    }

    /// How it has been silent, if it has acknowledged no operation for [`UNRESPONSIVE`], with one
    /// taking access away unacknowledged, or left one so for [`BEHIND`] at a pace that would not
    /// catch up within [`CATCHING_UP`], as of `now`, and is to be let go ([`Silence`]).
    pub(super) fn unresponsive(&self, now: std::time::Instant) -> Option<Silence> {
        Some(self.acks.look(now)).filter(|silence| silence.unresponsive())
    }

    /// Returns once its process has exited, holding no thread, its memory gone, and its mappings
    /// of the window; never, if it is this process.
    pub(super) async fn exited(&self) -> std::io::Result<()> {
        let Some(process) = &self.process else { return std::future::pending().await };
        process.exited().await
    }

    /// Its connection is gone, the process perhaps not: `reaching` pages, which go back once it
    /// is, it has [`EXITING`] to go, as it would were it exiting, and is let go otherwise. If the
    /// daemon let it go, kills it and returns once it has exited ([`Peer::exited`]). cladefs: one
    /// not exited [`KILLED_EXITING`] after, wedged, is said once, with its tenant and what is held
    /// for it, and counted ([`wedged`]) until it exits; what is held for it, waited for still, is no
    /// room on its way from then on, which shrinks and relief wait for (board 8535).
    pub(super) async fn gone(&self, reaching: bool) {
        let reaching_unlet = reaching && !self.let_go.load(Ordering::Acquire);
        if reaching_unlet {
            if let Some(daemon) = self.daemon.upgrade() {
                daemon.closed_reaching_pages.fetch_add(1, Ordering::Relaxed);
            }
        }
        let Some(process) = &self.process else { return };
        if reaching_unlet {
            if let Ok(exited) = tokio::time::timeout(EXITING, self.exited()).await {
                if let Err(err) = exited {
                    log::error!("cladefsd: waiting for a VM process to exit: {err}");
                }
                return;
            }
            self.let_go(format_args!("closed its connection, reaching pages still"));
        }
        if !self.let_go.load(Ordering::Acquire) {
            return;
        }
        // Which the daemon may, as it checked as the process connected (`Peer::connected`).
        if let Err(err) = process.signal(libc::SIGKILL) {
            log::error!("cladefsd: killing a VM process: {err}");
        }
        let exited = match tokio::time::timeout(KILLED_EXITING, self.exited()).await {
            Ok(exited) => exited,
            // Not exited within the bound, the timeout's error: it is wedged, waited for still.
            Err(_) => {
                let held = self.acks.wedged();
                let _wedged = self.daemon.upgrade().map(|daemon| Wedged::begin(&daemon));
                log::error!(
                    "cladefsd: a VM process of tenant {} has not exited {KILLED_EXITING:?} after the \
                     daemon killed it, as one in uninterruptible sleep or a frozen cgroup would not: \
                     {held} bytes of memory are held for it until it does",
                    self.tenant
                );
                self.exited().await
            }
        };
        if let Err(err) = exited {
            log::error!("cladefsd: waiting for a VM process to exit: {err}");
        }
    }
}

/// cladefs: how long a VM process the daemon killed has to exit before it counts as wedged, as in
/// uninterruptible sleep, or a frozen cgroup, where `SIGKILL` waits (board 8535): long past what
/// tearing down a large guest's memory takes (hotbed question 484).
pub(crate) const KILLED_EXITING: std::time::Duration = std::time::Duration::from_secs(10);

/// cladefs: a wedged VM process, counted on its daemon until dropped, as it exits at last
/// ([`Peer::gone`]).
pub(super) struct Wedged {
    pub(super) daemon: Arc<Daemon>,
}

impl Wedged {
    pub(super) fn begin(daemon: &Arc<Daemon>) -> Self {
        daemon.wedged.fetch_add(1, Ordering::Relaxed);
        Self { daemon: Arc::clone(daemon) }
    }
}

impl Drop for Wedged {
    fn drop(&mut self) {
        self.daemon.wedged.fetch_sub(1, Ordering::Relaxed);
    }
}

/// cladefs: how many VM processes `daemon` killed have not exited [`KILLED_EXITING`] after
/// (board 8535): what the metrics show, with the memory held for them
/// (`crate::slabs::wedged_bytes`).
pub(crate) fn wedged_on(daemon: &Daemon) -> u64 {
    daemon.wedged.load(Ordering::Relaxed)
}

/// cladefs: a VM process, other than this one, as a pidfd; on macOS, which has none, as its pid
/// and a kqueue watching it exit, made as it connected (board 13065, hotbed question 567). Under
/// madsim, none: a simulated guest is in the simulation's process ([`peer_process`]), so the type
/// has no values (doc-24, board 2912).
#[cfg(not(madsim))]
pub(super) enum VmProcess {
    #[cfg(target_os = "linux")]
    Pidfd(std::os::fd::OwnedFd),
    /// cladefs: its pid, and a kqueue holding an event once it exited (`EVFILT_PROC`,
    /// `NOTE_EXIT`), readable then, as a pidfd is. Signalled only while that holds none: a pid
    /// is another process's only once the one it named exited and its parent reaped it, and the
    /// VM processes an embedder starts are its own children (board 13460).
    #[cfg(target_os = "macos")]
    Pid { pid: libc::pid_t, exits: std::os::fd::OwnedFd },
    /// cladefs: in a test, this process, as one that never exits, however it is killed: as one in
    /// uninterruptible sleep, or a frozen cgroup, which no test can make (board 8535,
    /// [`UNKILLABLE`]).
    #[cfg(test)]
    Unkillable,
}
#[cfg(madsim)]
pub(super) enum VmProcess {}

/// cladefs: whether a test's VM processes connecting, this process's, are [`VmProcess::Unkillable`]:
/// the process's, a test's, which runs in a process of its own.
#[cfg(test)]
pub(crate) static UNKILLABLE: AtomicBool = AtomicBool::new(false);

impl VmProcess {
    /// Sends it `signal`: 0 sends none, but checks that this process may signal it.
    #[cfg(all(target_os = "linux", not(madsim)))]
    pub(super) fn signal(&self, signal: libc::c_int) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let pidfd = match self {
            Self::Pidfd(pidfd) => pidfd,
            #[cfg(test)]
            Self::Unkillable => return Ok(()),
        };
        // SAFETY: Signals the process the pidfd, which it keeps open, names.
        let sent = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if sent != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// On macOS, checks that this process may signal it, as signal 0 does on Linux, and sends no
    /// other: a pid names no process surely (no pidfd), its process perhaps exited and reaped and
    /// the pid another's between a check and the kill, which would end that other. Nothing it maps
    /// needs it killed on macOS, whose VM processes map no window yet (board 13069); a VM process
    /// let go there is waited for until it exits (board 13622).
    #[cfg(all(target_os = "macos", not(madsim)))]
    pub(super) fn signal(&self, signal: libc::c_int) -> std::io::Result<()> {
        use std::os::fd::AsFd;
        let (pid, exits) = match self {
            Self::Pid { pid, exits } => (*pid, exits),
            #[cfg(test)]
            Self::Unkillable => return Ok(()),
        };
        if signal != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "macOS names no process surely to kill (board 13622)",
            ));
        }
        if readable_now(exits.as_fd())? {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
        // SAFETY: Signal 0 sends nothing: it checks the pid's process may be signalled.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// cladefs: the child of this process's of the pid `child`, not reaped yet, so that its pid is
    /// surely its: a pidfd of it (`pidfd_open`); on macOS, a kqueue watching it exit
    /// ([`VmProcess::Pid`]).
    #[cfg(all(target_os = "linux", not(madsim)))]
    pub(super) fn child(child: libc::pid_t) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        // SAFETY: A plain system call making a descriptor of the process, which it returns.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) };
        if pidfd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let pidfd = libc::c_int::try_from(pidfd).map_err(std::io::Error::other)?;
        // SAFETY: A new descriptor, which the call gave this process.
        Ok(Self::Pidfd(unsafe { std::os::fd::OwnedFd::from_raw_fd(pidfd) }))
    }

    /// cladefs: [`VmProcess::child`] on macOS.
    #[cfg(all(target_os = "macos", not(madsim)))]
    pub(super) fn child(child: libc::pid_t) -> std::io::Result<Self> {
        Ok(Self::Pid { pid: child, exits: exits_of(child)? })
    }

    /// Returns once it has exited, holding no thread.
    #[cfg(not(madsim))]
    pub(super) async fn exited(&self) -> std::io::Result<()> {
        use std::os::fd::AsFd;
        let pidfd = match self {
            #[cfg(target_os = "linux")]
            Self::Pidfd(pidfd) => pidfd,
            #[cfg(target_os = "macos")]
            Self::Pid { exits, .. } => exits,
            #[cfg(test)]
            Self::Unkillable => return std::future::pending().await,
        };
        // A pidfd is readable once its process has exited; on macOS, its kqueue, once it holds
        // the exit's event.
        // SAFETY: `pidfd` is an `OwnedFd` owned by `self` and outlives `exited`, so the descriptor
        // stays valid and open until `AsyncFd` drops and deregisters it from the reactor.
        let exited = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(
                pidfd.as_fd(),
                tokio::io::Interest::READABLE,
            )
        };
        exited?.readable().await.map(drop)
    }

    #[cfg(madsim)]
    pub(super) fn signal(&self, _: libc::c_int) -> std::io::Result<()> {
        match *self {}
    }

    #[cfg(madsim)]
    pub(super) async fn exited(&self) -> std::io::Result<()> {
        match *self {}
    }

    /// Race-free PID of this VM process read from `/proc/self/fdinfo/<pidfd>`. Returns `None` once
    /// the process has exited (`Pid: 0` or `-1`) or outside Linux.
    #[cfg(all(target_os = "linux", not(madsim)))]
    pub(super) fn pid(&self) -> Option<libc::pid_t> {
        use std::os::fd::AsRawFd;
        let pidfd = match self {
            Self::Pidfd(pidfd) => pidfd,
            #[cfg(test)]
            Self::Unkillable => return None,
        };
        // Real Linux procfs fdinfo for a connected VM's pidfd, outside the simulation; unreadable
        // if the process exited or procfs is restricted, so skip it.
        let fdinfo =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
        let pid_str = fdinfo.lines().find_map(|line| line.strip_prefix("Pid:"))?.trim();
        // Malformed or negative Pid line (exited pidfd): treat as no live PID.
        let pid = pid_str.parse::<libc::pid_t>().ok()?;
        (pid > 0).then_some(pid)
    }

    /// cladefs: its pid, as it connected: a VM process an embedder started, its own child, whose
    /// pid no other process takes while it isn't reaped (board 13460).
    #[cfg(all(target_os = "macos", not(madsim)))]
    pub(super) fn pid(&self) -> Option<libc::pid_t> {
        match self {
            Self::Pid { pid, .. } => Some(*pid),
            #[cfg(test)]
            Self::Unkillable => None,
        }
    }
}

/// Live unified cgroup v2 relative paths of external VM processes currently connected to `daemon`,
/// resolved race-free by holding each peer's `SO_PEERPIDFD` open across `/proc/<pid>/cgroup` and
/// re-checking `fdinfo` `Pid:` afterwards so a recycled PID can never target an unrelated cgroup.
#[cfg(all(target_os = "linux", not(madsim)))]
pub(crate) fn connected_vm_cgroups(daemon: &Daemon) -> Vec<String> {
    let peers: Vec<Arc<Peer>> = daemon.vm_peers.lock().unwrap().clone();
    let mut paths = Vec::new();
    for peer in peers {
        let Some(process) = peer.process.as_ref() else { continue };
        let Some(pid_before) = process.pid() else { continue };
        // Real Linux procfs cgroup lookup for a connected VM process, outside the simulation;
        // unreadable if the process exited concurrently, so skip it.
        let Ok(raw) = std::fs::read_to_string(format!("/proc/{pid_before}/cgroup")) else {
            continue;
        };
        // Re-verify the pidfd still points to the same live PID after reading `/proc/<pid>/cgroup`.
        if process.pid() != Some(pid_before) {
            continue;
        }
        if let Some(rel) = crate::governor::cgroup_v2_path_of(&raw) {
            paths.push(rel.to_owned());
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// cladefs: the process at the other end of `stream`, as a pidfd, unless it is this one: the
/// socket's (`SO_PEERPIDFD`, Linux 6.5), which names the process that connected whatever became of
/// its pid. A kernel without it the daemon refuses at its start ([`require_peer_pidfds`], board
/// 8533): opening the pid `SO_PEERCRED` keeps (`pidfd_open`) raced a VM process that exits leaving
/// its socket to another, as a child, its pid then another process's, which the daemon would kill
/// in its place. Without it here, as in a test serving VM processes without booting a daemon, the
/// connection is refused.
#[cfg(madsim)]
pub(super) fn peer_process(_: &crate::wire::Stream) -> std::io::Result<Option<VmProcess>> {
    // cladefs: a simulated guest's, in this process, as a test's is (doc-24).
    Ok(None)
}

#[cfg(all(target_os = "linux", not(madsim)))]
pub(super) fn peer_process(stream: &crate::wire::Stream) -> std::io::Result<Option<VmProcess>> {
    let pid = crate::peer_cred::pid(stream, crate::peer_cred::Length::Kernel)?;
    if pid == std::process::id() as libc::pid_t {
        // cladefs: or, as a test asks, one that never exits (board 8535).
        #[cfg(test)]
        if UNKILLABLE.load(Ordering::Relaxed) {
            return Ok(Some(VmProcess::Unkillable));
        }
        return Ok(None);
    }
    Ok(Some(VmProcess::Pidfd(peer_pidfd(stream.as_fd())?)))
}

/// cladefs: the process at the other end of `stream`, unless it is this one, as on Linux: on
/// macOS, its pid (`LOCAL_PEERPID`), watched at once for its exit by a kqueue of its own
/// ([`VmProcess::Pid`]). One that exited already (`ESRCH`) is refused, as its pid is no longer
/// surely its.
#[cfg(all(target_os = "macos", not(madsim)))]
pub(super) fn peer_process(stream: &crate::wire::Stream) -> std::io::Result<Option<VmProcess>> {
    let pid = crate::peer_cred::pid(stream, crate::peer_cred::Length::Kernel)?;
    if pid == std::process::id() as libc::pid_t {
        // cladefs: or, as a test asks, one that never exits (board 8535).
        #[cfg(test)]
        if UNKILLABLE.load(Ordering::Relaxed) {
            return Ok(Some(VmProcess::Unkillable));
        }
        return Ok(None);
    }
    Ok(Some(VmProcess::Pid { pid, exits: exits_of(pid)? }))
}

/// cladefs: a kqueue holding an event once the process `pid` exited (`EVFILT_PROC`, `NOTE_EXIT`),
/// readable then, as a pidfd is: `ESRCH` if it exited already.
#[cfg(all(target_os = "macos", not(madsim)))]
pub(super) fn exits_of(pid: libc::pid_t) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: Makes a kqueue, owned below.
    let queue = unsafe { libc::kqueue() };
    if queue < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: Just made, and owned here.
    let exits = unsafe { std::os::fd::OwnedFd::from_raw_fd(queue) };
    // SAFETY: A zeroed kevent is a valid empty one.
    let mut change: libc::kevent = unsafe { std::mem::zeroed() };
    change.ident = pid as libc::uintptr_t;
    change.filter = libc::EVFILT_PROC;
    change.flags = libc::EV_ADD | libc::EV_ONESHOT;
    change.fflags = libc::NOTE_EXIT;
    // SAFETY: Registers the process `pid` with the kqueue, waiting for nothing.
    let added = unsafe {
        libc::kevent(exits.as_raw_fd(), &change, 1, std::ptr::null_mut(), 0, std::ptr::null())
    };
    if added != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(exits)
}

/// cladefs: whether `fd` is readable now, without waiting: on macOS, whether a VM process's
/// kqueue holds its exit ([`VmProcess::Pid`]).
#[cfg(all(target_os = "macos", not(madsim)))]
pub(super) fn readable_now(fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut poll = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: Polls a descriptor the caller keeps open, without waiting.
    match unsafe { libc::poll(&mut poll, 1, 0) } {
        ready if ready < 0 => Err(std::io::Error::last_os_error()),
        ready => Ok(ready > 0),
    }
}

/// cladefs: the pidfd of the process at the other end of the Unix socket `socket`
/// (`SO_PEERPIDFD`): `ENOPROTOOPT` said as needing Linux 6.5 (board 8533).
#[cfg(all(target_os = "linux", not(madsim)))]
pub(super) fn peer_pidfd(
    socket: std::os::fd::BorrowedFd<'_>,
) -> std::io::Result<std::os::fd::OwnedFd> {
    crate::peer_cred::pidfd(&socket, crate::peer_cred::Length::Kernel).map_err(|err| {
        match err.raw_os_error() {
            Some(libc::ENOPROTOOPT) => std::io::Error::new(
                err.kind(),
                format!(
                    "the kernel has no SO_PEERPIDFD ({err}): the extent daemon needs Linux 6.5 or \
                     later, to know which process to kill of a VM process's socket"
                ),
            ),
            _ => err,
        }
    })
}

/// cladefs: whether the kernel says which process is at the other end of a Unix socket
/// (`SO_PEERPIDFD`, Linux 6.5), as the daemon needs to serve VM processes ([`peer_process`]): asked
/// once, as it starts, of a pair of sockets of its own, so that a daemon on an older kernel refuses
/// to start, naming the version, rather than refuse every VM process (board 8533). Under madsim,
/// whose guests are in the simulation's process, nothing to ask; nor on macOS, which says a peer's
/// pid always (`LOCAL_PEERPID`, [`VmProcess::Pid`]).
pub(crate) fn require_peer_pidfds() -> std::io::Result<()> {
    #[cfg(all(target_os = "linux", not(madsim)))]
    {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair()?;
        drop(peer_pidfd(ours.as_fd())?);
    }
    Ok(())
}

/// cladefs: what of the guest's access a fault the window resolved as `faulted` refused, if it
/// refused any, to tell of: an access to a page mapped nothing at. A probe ([`FAULT_PROBE`]) is
/// the VM process's own, of the page after one a write faulted on, which the guest may map nothing
/// at: its refusal refuses the guest nothing. Told of as the guest's, it filled cladefsd's log
/// with refusals no access of the guest's met (r544). The words are the log's, which
/// `scripts/dax-refusals.py` reads. A write refused, a "store" there, is the VM process's to tell
/// of now, which copies on write itself (doc-26).
pub(super) fn refusal(fault: &Fault, faulted: Result<(), Errno>) -> Option<&'static str> {
    match faulted {
        _ if fault.probe => None,
        Err(Errno::ENOENT) => Some("an access to nothing mapped"),
        _ => None,
    }
}

/// cladefs: quarantines `freed`, a run freed, which the VM processes it was staged to may still
/// reach, as a stage operation taking it away may be unacknowledged (`slabs::quarantine_with`,
/// TASK-79.9): until each of them still connected has made those it was sent so far, or gone
/// (doc-26, spec rules waitsForStaged and scopedWaits). No other VM process holds it back: a
/// tenant's runs are staged to that tenant's VM processes alone, so another tenant's frozen VM
/// never holds them; a public base's, to those that mapped it. One staged that is gone has exited,
/// its mappings with it ([`Peer::gone`]). The run is freed as the last of them lets go: at once, if
/// none waits.
pub(super) fn quarantine(freed: cladefs_core::slabs::Quarantined) {
    let live: Vec<Arc<Daemon>> = {
        let mut daemons = DAEMONS.lock().unwrap();
        let mut live = Vec::with_capacity(daemons.len());
        daemons.retain(|entry| match entry.upgrade() {
            Some(daemon) => {
                live.push(daemon);
                true
            }
            None => false,
        });
        live
    };
    let tid = std::thread::current().id();
    let waiting = live.iter().find_map(|daemon| {
        daemon
            .parking
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(id, _)| *id == tid)
            .map(|(_, waiting)| Arc::clone(waiting))
    });
    if let Some(waiting) = &waiting {
        waiting.parked.fetch_add(1, Ordering::SeqCst);
    }
    let staged = freed.staged().to_vec();
    let counted = AtomicBool::new(waiting.is_some());
    let freed = Arc::new(Parked { freed: Some(freed), waiting, counted });
    for daemon in &live {
        for peer in daemon.vm_peers.lock().unwrap().iter().filter(|peer| staged.contains(&peer.id))
        {
            peer.acks.park(&freed);
        }
    }
}

/// cladefs: a run quarantined ([`quarantine`]), freed as it is dropped; and, if it was freed by
/// what counts what it frees, what it waits on ([`Parking`]), and whether that counts it still.
pub(super) struct Parked {
    pub(super) freed: Option<cladefs_core::slabs::Quarantined>,
    pub(super) waiting: Option<Arc<Waiting>>,
    pub(super) counted: AtomicBool,
}

impl Parked {
    /// cladefs: it is held for a wedged VM process (board 8535): no room on its way, for relief
    /// ([`crate::slabs::Quarantined::wedged`]), nor for the shrink that freed it, which waits for
    /// it no more.
    pub(super) fn wedged(&self) {
        if let Some(freed) = &self.freed {
            freed.wedged();
        }
        self.uncount();
    }

    /// cladefs: its pages.
    pub(super) fn pages(&self) -> u64 {
        self.freed.as_ref().map_or(0, cladefs_core::slabs::Quarantined::pages)
    }

    /// cladefs: what it waits on counts it no more, if it did.
    pub(super) fn uncount(&self) {
        if let Some(waiting) = &self.waiting
            && self.counted.swap(false, Ordering::SeqCst)
        {
            let prev = waiting.parked.fetch_sub(1, Ordering::SeqCst);
            waiting.freed.notify(usize::MAX);
            if prev == 1
                && let Some(wake) = &waiting.wake
            {
                wake();
            }
        }
    }
}

impl Drop for Parked {
    fn drop(&mut self) {
        drop(self.freed.take());
        self.uncount();
    }
}

/// cladefs: how many batches of the pages a shrink freed are quarantined still ([`Parking`]), and
/// what says one of them is free.
#[derive(Default)]
pub(crate) struct Waiting {
    pub(super) parked: std::sync::atomic::AtomicUsize,
    pub(super) freed: event_listener::Event,
    pub(super) wake: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// cladefs: has the pages a shrink frees, quarantined ([`quarantine`]), counted until they are
/// free, which [`Parking::wait`] (async) or the unified eviction thread (sync) waits for
/// (TASK-79.9, board 11703).
pub(crate) struct Parking(Arc<Waiting>);

impl Parking {
    /// Counts nothing yet: what is freed in [`Parking::counting`] alone.
    pub(crate) fn new() -> Self {
        Self(Arc::default())
    }

    /// Counts quarantined runs and invokes `wake` once all counted runs are released (board 11703).
    #[cfg(not(madsim))]
    pub(crate) fn with_wake(wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self(Arc::new(Waiting {
            parked: std::sync::atomic::AtomicUsize::new(0),
            freed: event_listener::Event::new(),
            wake: Some(wake),
        }))
    }

    /// cladefs: `free`'s output, counting the pages it frees on this thread on `daemon` as it runs
    /// (board 2946, board 11703).
    pub(crate) fn counting<T>(&self, daemon: &Daemon, free: impl FnOnce() -> T) -> T {
        struct Restore<'a>(&'a Daemon, std::thread::ThreadId);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let mut parking = self.0.parking.lock().unwrap();
                if let Some(pos) = parking.iter().rposition(|(tid, _)| *tid == self.1) {
                    parking.remove(pos);
                }
            }
        }
        let tid = std::thread::current().id();
        daemon.parking.lock().unwrap().push((tid, Arc::clone(&self.0)));
        let _restore = Restore(daemon, tid);
        free()
    }

    /// Whether pages it counted are quarantined still.
    pub(crate) fn parked(&self) -> bool {
        self.0.parked.load(Ordering::SeqCst) > 0
    }

    /// Waits until the pages it counted are free: once every VM process that may reach them has
    /// made the stage operations taking them away, or the daemon let it go, which it does once it
    /// has stopped answering ([`Peer::unresponsive`]), and it exited. cladefs: holding no thread
    /// (board 2946): it listens before it looks again, so that a batch freed between the two wakes
    /// it. cladefs: or until those left are held for wedged VM processes, which may never exit
    /// ([`Parked::wedged`], board 8535); its callers bound it besides (`memory::evict_until`).
    pub(crate) async fn wait(&self) {
        while self.parked() {
            let freed = self.0.freed.listen();
            if !self.parked() {
                return;
            }
            freed.await;
        }
    }
}

/// The most bytes the daemon has queued for a VM process connected, which its socket has not
/// taken.
#[cfg(all(test, not(madsim)))]
#[cfg(target_os = "linux")]
pub(crate) fn most_queued() -> u64 {
    Daemon::process()
        .vm_peers
        .lock()
        .unwrap()
        .iter()
        .map(|peer| peer.sender.queued())
        .max()
        .unwrap_or(0)
}

/// cladefs: lets the VM processes on `daemon` that stopped answering go ([`Peer::unresponsive`]),
/// or reading what the daemon sends them ([`AsyncSender::stalled`], board 8459), looking every
/// [`WATCH_EVERY`], for as long as `daemon` lives.
/// cladefs: what the VM processes' watchdog ([`watch`]) is called, as a panic in it names it
/// (board 9414).
pub(super) const WATCHDOG: &str = "cladefsd watchdog";

pub(super) async fn watch(daemon: Weak<Daemon>) {
    let mut every = tokio::time::interval(WATCH_EVERY);
    loop {
        every.tick().await;
        let Some(daemon) = daemon.upgrade() else { break };
        let now = std::time::Instant::now();
        let (unresponsive, stalled): (Vec<_>, Vec<_>) = {
            let peers = daemon.vm_peers.lock().unwrap();
            let unresponsive = (peers.iter())
                .filter_map(|peer| Some((peer.clone(), peer.unresponsive(now)?)))
                .collect();
            // Bound both silence and the age of queued replies (boards 8459, 17162).
            let stall = stall_bound();
            let stalled = (peers.iter())
                .map(|peer| (peer.clone(), peer.sender.stalled(now)))
                .filter(|(_, stalled)| *stalled >= stall)
                .collect();
            (unresponsive, stalled)
        };
        // Let go without holding the VM processes connected, which every page freed takes.
        for (peer, silence) in unresponsive {
            let queued = peer.sender.queued();
            peer.let_go(format_args!(
                "stopped answering stage operations: {silence}, {queued} bytes queued for it"
            ));
        }
        let stall = stall_bound();
        for (peer, stalled) in stalled {
            let queued = peer.sender.queued();
            peer.let_go(format_args!(
                "slow reader with {queued} bytes queued, stalled {stalled:?} of {stall:?} allowed"
            ));
        }
    }
}

/// A window's second stage in a VM process's memory: its changes go to the VM process, which makes
/// them in order before it takes the replies that follow them. cladefs: none is waited for, as the
/// kernel makes them with its locks held, which a VM process that stopped answering would hold for
/// good (TASK-79.9): one that takes access to pages away is acknowledged, and the guest has no
/// access to a page the kernel frees, reuses or shares next, as what was freed waits for it
/// ([`quarantine`]).
pub(super) struct VmProcessStage {
    pub(super) sender: Arc<AsyncSender>,
    pub(super) acks: Arc<Acks>,
    /// Its VM process: what the runs it maps are staged to (doc-26).
    pub(super) vm: cladefs_core::slabs::VmProcessId,
    /// cladefs: the operations of the change the window is making, if it is, held back to be sent
    /// together as it ends (TASK-91.16). The window makes its changes, and every call here, under
    /// its lock (`SecondStage::begin_change`): nothing else of the window's comes between, nor
    /// does any wait, so that the guest's access to a page waits for no operation held back
    /// (TASK-160.11).
    pub(super) change: SharedLock<Mutex<Option<Vec<StageOp>>>>,
}

impl VmProcessStage {
    /// Sends the stage operation `op`, or holds it back with the change being made.
    pub(super) fn send(&self, op: StageOp) {
        let mut change = self.change.with(Mutex::lock);
        match change.as_mut() {
            Some(ops) => ops.push(op),
            None => self.send_now(vec![op]),
        }
    }

    /// Coalesces `ops` (folding unmap+mapped+map runs into atomic `STAGE_REMAP` messages, board
    /// 11673) and sends them at once, in order, each with the next ID ([`Acks::sent`]), given as
    /// they are queued, so that IDs reach the VM process in order: the VM process acknowledges
    /// those that take access to pages away ([`StageOp::taking`]), each for every ID before it.
    pub(super) fn send_now(&self, ops: Vec<StageOp>) {
        let coalesced = cladefs_wire::codec::coalesce_stage_ops(ops);
        let stages = || {
            coalesced
                .iter()
                .map(|op| Stage { id: self.acks.sent(op), op: op.clone() }.encode())
                .collect()
        };
        // Failing, the VM process is gone, and its mappings with it.
        let _ = self.sender.send_all(stages);
    }
}

impl SecondStage for VmProcessStage {
    fn vm_process(&self) -> Option<cladefs_core::slabs::VmProcessId> {
        Some(self.vm)
    }

    fn map(&self, offset: u64, phys: cladefs_core::pages::PhysLocation, len: u64) {
        self.send(StageOp::Map { offset, phys, len });
        cladefs_core::stats::add(cladefs_core::stats::Counter::StageMaps, 1);
        cladefs_core::stats::add(cladefs_core::stats::Counter::StageMapBytes, len);
    }

    fn begin_change(&self) {
        let before = self.change.with(Mutex::lock).replace(Vec::new());
        assert!(before.is_none(), "a window's change begun in another");
    }

    /// cladefs: as a change's drop ends it: during a panic, which a window's lock held has aborted
    /// the daemon for, unless a test's window, panicking no more (TASK-149.24).
    fn end_change(&self) {
        let mut change = self.change.with(Mutex::lock);
        let Some(ops) = change.take() else {
            assert!(std::thread::panicking(), "a window's change ended, not begun");
            return;
        };
        if !ops.is_empty() {
            self.send_now(ops);
        }
    }

    fn unmap(&self, offset: u64, len: u64, private: cladefs_core::dax::Private) {
        let keep_private = private == cladefs_core::dax::Private::Keep;
        self.send(StageOp::Unmap { offset, len, keep_private });
    }

    fn window_mapped(&self, offset: u64, len: u64) {
        self.send(StageOp::Mapped { offset, len });
    }
}
