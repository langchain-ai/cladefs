// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Live memory backends: the daemon's registry of them, and pausing one to swap its memory cell.

use super::*;

/// Per-daemon registry of active `ServeMemory` handlers keyed by canonical cell directory path,
/// enabling `PromoteEphemeralCell` to swap an open ephemeral `Kind::Memory` cell to bucket-backed
/// without disconnecting Firecracker.
pub(crate) struct LiveBackends {
    #[cfg(target_os = "linux")]
    pub(super) diagnostics: disk_metrics::Diagnostics,
    #[cfg(target_os = "linux")]
    pub(crate) exports: post_copy::Exports,
    pub(super) next_id: AtomicU64,
    pub(super) entries: Mutex<HashMap<PathBuf, LiveBackendHandle>>,
}

impl LiveBackends {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            diagnostics: disk_metrics::Diagnostics::default(),
            #[cfg(target_os = "linux")]
            exports: post_copy::Exports::default(),
            next_id: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn get(&self, path: &std::path::Path) -> Option<LiveBackendHandle> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner).get(path).cloned()
    }

    pub(super) fn register(
        &self,
        daemon: &Arc<crate::Daemon>,
        path: PathBuf,
        tx: mpsc::Sender<SwapRequest>,
        bell: Arc<Bell>,
        arena: Arc<cladefs_core::pages::Arena>,
        #[cfg(target_os = "linux")] endpoint: post_copy::Endpoint,
    ) -> Result<LiveGuard, Error> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = LiveBackendHandle {
            id,
            tx,
            bell,
            arena,
            #[cfg(target_os = "linux")]
            endpoint,
        };
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(target_os = "linux")]
        if self.exports.retired() {
            return Err(Error::internal("host retired"));
        }
        if let Some(_previous) = entries.insert(path.clone(), handle) {
            #[cfg(target_os = "linux")]
            self.revoke(&_previous.endpoint);
        }
        Ok(LiveGuard { daemon: Arc::clone(daemon), path, id })
    }

    pub(super) fn unregister(&self, path: &std::path::Path, id: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.get(path).is_some_and(|entry| entry.id == id) {
            #[cfg(target_os = "linux")]
            if let Some(entry) = entries.get(path) {
                self.revoke(&entry.endpoint);
            }
            entries.remove(path);
        }
    }
}

pub(super) struct LiveGuard {
    pub(super) daemon: Arc<crate::Daemon>,
    pub(super) path: PathBuf,
    pub(super) id: u64,
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.daemon.memory_backends.unregister(&self.path, self.id);
    }
}

#[derive(Clone)]
pub(crate) struct LiveBackendHandle {
    #[cfg(target_os = "linux")]
    pub(super) endpoint: post_copy::Endpoint,
    pub(super) id: u64,
    pub(super) tx: mpsc::Sender<SwapRequest>,
    pub(super) bell: Arc<Bell>,
    pub(super) arena: Arc<cladefs_core::pages::Arena>,
}

/// Shared two-phase ownership slot between `LiveBackendHandle::pause_for_swap_within` and
/// `Vm::handle_swap` (review 550 #3556). Strictly linearizes timeout/cancellation against handoff
/// so `handle_swap` never parks without a coordinator that will either resume or abort it.
pub(super) enum SwapSlotState {
    /// Coordinator is waiting for `handle_swap` to hand over its `EmbeddedCell`.
    Pending(Option<tokio::sync::oneshot::Sender<Arc<EmbeddedCell>>>),
    /// Coordinator timed out or was cancelled BEFORE `handle_swap` committed to parking;
    /// `handle_swap` keeps/restores its live handle and never waits on `reopen`.
    Cancelled,
    /// `handle_swap` sent its `EmbeddedCell` on the oneshot and is now parked on `reopen`.
    /// Coordinator MUST send a `ReopenCell` (returning the original `embedded` if abandoning).
    HandedOver,
}

pub(super) struct SwapRequest {
    pub(super) slot: Arc<Mutex<SwapSlotState>>,
    pub(super) reopen: tokio::sync::oneshot::Receiver<ReopenCell>,
}

/// Ensures that even if `pause_for_swap_within` is cancelled, timed out, or dropped mid-await,
/// `slot` is atomically marked `Cancelled` (if still pending) or any concurrently handed-over
/// `EmbeddedCell` is returned immediately on `reopen` so the live VM never disconnects (review 550
/// #3556).
pub(super) struct SwapWaitGuard {
    pub(super) slot: Arc<Mutex<SwapSlotState>>,
    pub(super) released_rx: Option<tokio::sync::oneshot::Receiver<Arc<EmbeddedCell>>>,
    pub(super) reopen_tx: Option<tokio::sync::oneshot::Sender<ReopenCell>>,
    pub(super) completed: bool,
}

impl SwapWaitGuard {
    pub(super) fn abandon(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        let handed_over = {
            let mut state = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
            match &mut *state {
                SwapSlotState::Pending(tx) => {
                    tx.take();
                    *state = SwapSlotState::Cancelled;
                    false
                }
                SwapSlotState::Cancelled => false,
                SwapSlotState::HandedOver => true,
            }
        };
        if handed_over
            && let Some(mut rx) = self.released_rx.take()
            && let Ok(embedded) = rx.try_recv()
            && let Some(reopen) = self.reopen_tx.take()
        {
            let (ack_tx, _ack_rx) = tokio::sync::oneshot::channel();
            // A closed channel means the receiver has gone.
            let _ = reopen.send(ReopenCell { embedded: Ok(embedded), ack: ack_tx });
        }
    }
}

impl Drop for SwapWaitGuard {
    fn drop(&mut self) {
        self.abandon();
    }
}

pub(super) struct ReopenCell {
    pub(super) embedded: Result<Arc<EmbeddedCell>, Error>,
    pub(super) ack: tokio::sync::oneshot::Sender<Result<(), Error>>,
}

/// Maximum time `PromoteEphemeralCell` waits for a live `ServeMemory` handler to park for a
/// cutover swap before failing with `EBUSY` (review 541 #3503).
pub(super) const SWAP_PAUSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Active pause held by `PromoteEphemeralCell` while a live `ServeMemory` handler has handed over
/// its `EmbeddedCell` (and its continuous `CellTable` `Hold`) and waits for the reopened cell.
pub(crate) struct PausedBackend {
    pub(super) arena: Arc<cladefs_core::pages::Arena>,
    pub(super) embedded: Option<Arc<EmbeddedCell>>,
    pub(super) reopen: Option<tokio::sync::oneshot::Sender<ReopenCell>>,
}

impl LiveBackendHandle {
    /// Asks the live `ServeMemory` handler to hand over its `EmbeddedCell` and park until
    /// [`PausedBackend::resume`] or [`PausedBackend::abort`] is called, bounded by
    /// [`SWAP_PAUSE_TIMEOUT`] and caller cancellation (review 541 #3502, #3503, review 550 #3556).
    ///
    /// Returns `Ok(None)` if the handler exited before accepting the swap, `Err(Errno::EBUSY)` if
    /// the handler did not acknowledge before the deadline, or `Err(Errno::ECONNABORTED)` if the
    /// caller cancelled.
    pub(crate) async fn pause_for_swap(&self) -> Result<Option<PausedBackend>, Errno> {
        self.pause_for_swap_within(SWAP_PAUSE_TIMEOUT).await
    }

    pub(crate) async fn pause_for_swap_within(
        &self,
        wait: Duration,
    ) -> Result<Option<PausedBackend>, Errno> {
        let (released_tx, released_rx) = tokio::sync::oneshot::channel();
        let (reopen_tx, reopen_rx) = tokio::sync::oneshot::channel();
        let slot = Arc::new(Mutex::new(SwapSlotState::Pending(Some(released_tx))));
        if self.tx.send(SwapRequest { slot: Arc::clone(&slot), reopen: reopen_rx }).is_err() {
            return Ok(None);
        }
        let mut guard = SwapWaitGuard {
            slot,
            released_rx: Some(released_rx),
            reopen_tx: Some(reopen_tx),
            completed: false,
        };
        self.bell.ring();
        let rx = guard.released_rx.as_mut().expect("just set");
        let waited = cladefs_core::caller::until_gone(tokio::time::timeout(wait, rx)).await;
        match waited {
            None => {
                guard.abandon();
                Err(Errno::ECONNABORTED)
            }
            Some(Err(_elapsed)) => {
                guard.abandon();
                Err(Errno::EBUSY)
            }
            Some(Ok(Err(_closed))) => {
                guard.completed = true;
                Ok(None)
            }
            Some(Ok(Ok(embedded))) => {
                guard.completed = true;
                Ok(Some(PausedBackend {
                    arena: Arc::clone(&self.arena),
                    embedded: Some(embedded),
                    reopen: guard.reopen_tx.take(),
                }))
            }
        }
    }
}

impl PausedBackend {
    pub(crate) fn arena(&self) -> &Arc<cladefs_core::pages::Arena> {
        &self.arena
    }

    /// Takes the handed-over [`EmbeddedCell`] so the caller can release it while retaining its
    /// `CellTable` `Hold` continuously across cutover (review 541 #3502).
    pub(crate) fn take_embedded(&mut self) -> Option<Arc<EmbeddedCell>> {
        self.embedded.take()
    }

    /// Hands `embedded` back to the parked `ServeMemory` handler and waits until it has reopened
    /// `BlockDevice` and rebound all cached memory extents.
    pub(crate) async fn resume(mut self, embedded: Arc<EmbeddedCell>) -> Result<(), Error> {
        let Some(reopen) = self.reopen.take() else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        if reopen.send(ReopenCell { embedded: Ok(embedded), ack: ack_tx }).is_err() {
            return Ok(());
        }
        match ack_rx.await {
            Ok(res) => res,
            // Handler exited concurrently while finishing the swap.
            Err(_) => Ok(()),
        }
    }

    /// Wakes the parked `ServeMemory` handler with a fatal error when the cell cannot be reopened
    /// (for example after an uncertain bucket head swap with `PROMOTING_MARKER` still on disk).
    pub(crate) fn abort(mut self, reason: String) {
        if let Some(reopen) = self.reopen.take() {
            let (ack_tx, _ack_rx) = tokio::sync::oneshot::channel();
            // A closed channel means the receiver has gone.
            let _ = reopen.send(ReopenCell { embedded: Err(Error::internal(reason)), ack: ack_tx });
        }
    }
}
