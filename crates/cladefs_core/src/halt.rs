// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what an open cell does once a panic went through it: it is halted (TASK-153.16). It
//! serves nothing more, each request failing with `EIO`, rather than panicking at its locks'
//! poison, as every request after the first did in TASK-104, TASK-105 and TASK-150.20; and nothing
//! reads what the panic left half done. Its guest's filesystem meets `EIO` and stops, its VM with
//! it. The connection's end closes it, and the next to open it has it as of its last commit: an open cell is usable again opened anew, as after a
//! crash.
//!
//! An open cell's locks are [`CellMutex`]es and [`CellRwLock`]s, locked only through its [`Halt`]:
//! `EIO` once it is halted, and a guard ([`CellGuard`]) dropped as a panic unwinds halts it. So no
//! lock of an open cell's is held across a panic without halting it, and none is locked poisoned.
//! What panics beneath an open cell, past its locks, the extent daemon halts it for, as it answers
//! the request that panicked.
//!
//! cladefs: an open cell is halted too as its host is told its tenant's KEK is revoked or
//! destroyed, or its cell shredded ([`halt_cells`], doc-16, Shredding; TASK-411.7): each request
//! failing with `EACCES` then, as a cell of such a tenant or a shredded cell refuses to open. So a
//! host finds the open cells to halt by their cells: every halt of the process is listed, weakly,
//! with its open cell's.
//!
//! A halted open cell is not fenced: fencing is a later taking's cutting a writer off
//! (`Error::Fenced`).
//!
//! A lock shared beyond one open cell, which no halt contains, as the process's cache of extents, a
//! window's, a connection's, or `local_cell`'s open cell's, which the cells a base is attached to
//! share, is an `local_cell::shared::SharedLock`: a panic holding one stops the daemon
//! (TASK-149.24).

use crate::CellId;
use crate::error::{Errno, Result};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, OnceLock, Weak};
use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Whether an open cell is halted, the errno its requests fail with, and why: by the first panic to
/// go through it, or the first shredding of its tenant or cell its host is told of.
pub struct Halt(Arc<HaltState>);

struct HaltState {
    /// The open cell's path, which its log names.
    cell_dir: PathBuf,
    why: OnceLock<(Errno, String)>,
}

struct RegistryInner {
    halts: Vec<(CellId, Weak<HaltState>)>,
    /// Host-local ephemeral cells observed on this host (opening, open, or closed with cached
    /// extents/rings), mapped to the monotonic generation at which they were last noted. Pruned
    /// against active/cached/ring cells using a generation snapshot taken before the live scan so
    /// concurrent ephemeral opens are never erased and dead IDs never accumulate between event
    /// gaps (board 15202, review 288 #1649, review 290 #1664-#1666).
    ephemeral: std::collections::HashMap<CellId, u64>,
    /// Monotonic counter incremented on every ephemeral provenance note.
    ephemeral_gen: u64,
    /// Reference counts of in-flight ephemeral create/fork/open operations whose ring/halt may
    /// not yet be visible in `live_and_cached_cells` (review 290 #1665).
    in_flight_ephemeral: std::collections::HashMap<CellId, usize>,
}

/// cladefs: per-host weak registry of open cells' halts, owned by [`crate::Host`].
pub struct Registry(Mutex<RegistryInner>);

impl Registry {
    pub fn new() -> Self {
        Self(Mutex::new(RegistryInner {
            halts: Vec::new(),
            ephemeral: std::collections::HashMap::new(),
            ephemeral_gen: 0,
            in_flight_ephemeral: std::collections::HashMap::new(),
        }))
    }
}

impl Halt {
    /// The halt of the open cell at `cell_dir` on `host`, of `cell`, not halted: listed among
    /// `host`'s.
    pub fn new_on(host: &crate::Host, cell_dir: &Path, cell: CellId) -> Self {
        Self::register_on(host, cell_dir, cell, false)
    }

    /// Like [`Halt::new_on`], marking the open cell as host-local ephemeral so post-gap bucket
    /// `events` reconciliation does not misinterpret its absent bucket `Head` as a GC'd shredded
    /// cell (board 15202).
    pub fn new_ephemeral_on(host: &crate::Host, cell_dir: &Path, cell: CellId) -> Self {
        Self::register_on(host, cell_dir, cell, true)
    }

    fn register_on(host: &crate::Host, cell_dir: &Path, cell: CellId, ephemeral: bool) -> Self {
        let state = Arc::new(HaltState { cell_dir: cell_dir.to_owned(), why: OnceLock::new() });
        let mut inner = host.halts.0.lock().unwrap();
        inner.halts.retain(|(_, halt)| halt.strong_count() > 0);
        inner.halts.push((cell, Arc::downgrade(&state)));
        if ephemeral {
            inner.ephemeral_gen = inner.ephemeral_gen.saturating_add(1);
            let noted_gen = inner.ephemeral_gen;
            inner.ephemeral.insert(cell, noted_gen);
        } else {
            // Opening a bucket-backed (e.g. promoted) cell clears any prior ephemeral missing-head
            // exemption so post-gap reconciliation still fences it if shredded and GC'd (review
            // 290 finding 1664).
            inner.ephemeral.remove(&cell);
        }
        Self(state)
    }

    /// [`Halt::new_on`] on the process's default host outside `madsim`.
    #[cfg(all(test, not(madsim)))]
    pub fn new(cell_dir: &Path, cell: CellId) -> Self {
        Self::new_on(crate::Host::process(), cell_dir, cell)
    }

    /// Halts the open cell, as `why` says, unless it is already: logged once. Its requests fail
    /// with `EIO`.
    pub fn halt(&self, why: impl FnOnce() -> String) {
        self.0.halt(Errno::EIO, why);
    }

    /// Halts the open cell with `errno`, as `why` says, unless it is already: logged once.
    pub fn halt_with(&self, errno: Errno, why: impl FnOnce() -> String) {
        self.0.halt(errno, why);
    }

    /// Whether the open cell is halted.
    pub fn is_halted(&self) -> bool {
        self.0.why.get().is_some()
    }

    /// The errno its requests fail with, if the open cell is halted.
    pub fn errno(&self) -> Option<Errno> {
        self.0.why.get().map(|(errno, _)| *errno)
    }

    /// The errno its requests fail with, if the open cell is halted: `EIO`, or `EACCES` for an open
    /// cell whose tenant's or cell's keys its host forgot.
    pub fn check(&self) -> Result<()> {
        self.errno().map_or(Ok(()), Err)
    }

    /// `locked`, the guard of the open cell's lock called `lock`, held: `EIO`, the lock let go of,
    /// if the open cell is halted, as it may have been while this waited for it; or if the lock is
    /// poisoned, which halts it, though no lock of an open cell's is poisoned unhalted.
    fn guard<G>(&self, lock: &'static str, locked: LockResult<G>) -> Result<CellGuard<'_, G>> {
        let guard = locked.map_err(|_| {
            self.halt(|| format!("its {lock} lock found poisoned"));
            Errno::EIO
        })?;
        self.check()?;
        let guard = CellGuard { guard, halt: self, lock };
        #[cfg(any(test, feature = "testing"))]
        tests::panic_if_asked(lock);
        Ok(guard)
    }
}

impl HaltState {
    /// Halts the open cell, its requests failing with `errno`, as `why` says, unless it is already:
    /// logged once. Returns whether this halted it.
    fn halt(&self, errno: Errno, why: impl FnOnce() -> String) -> bool {
        let mut said = None;
        self.why.get_or_init(|| (errno, said.insert(why()).clone()));
        let Some(why) = said else { return false };
        log::error!(
            "cladefs: the open cell at {} is halted, {why}: it serves nothing more, each request \
             failing with {errno:?}, until it is opened anew, as of its last commit",
            self.cell_dir.display()
        );
        true
    }
}

/// cladefs: halts every open cell on `host` whose cell `scope` says is of it, its requests
/// failing with `errno` from then on, as `why` says (TASK-411.7). Returns how many it halted,
/// those halted already left out.
pub fn halt_cells_on(
    host: &crate::Host,
    scope: impl Fn(CellId) -> bool,
    errno: Errno,
    why: &str,
) -> usize {
    let halts: Vec<Arc<HaltState>> = (host.halts.0.lock().unwrap().halts.iter())
        .filter(|(cell, _)| scope(*cell))
        .filter_map(|(_, halt)| halt.upgrade())
        .collect();
    halts.iter().filter(|halt| halt.halt(errno, || why.to_owned())).count()
}

/// cladefs: the [`CellId`]s of every currently open, unhalted cell on `host`, used by
/// `cladefsd::events` to reconcile missed `CellShredded` events when the event tail was trimmed
/// (board 11665).
pub fn live_cells_on(host: &crate::Host) -> Vec<CellId> {
    let mut inner = host.halts.0.lock().unwrap();
    let mut cells = Vec::new();
    inner.halts.retain(|(cell, halt)| match halt.upgrade() {
        Some(state) => {
            if state.why.get().is_none() {
                cells.push(*cell);
            }
            true
        }
        None => false,
    });
    cells
}

/// RAII guard keeping `cell` protected from ephemeral-provenance pruning while its create, fork,
/// or open is in flight (before its ring, cache entry, or `Halt` is published; review 290 #1665).
pub struct EphemeralOpening<'a> {
    host: &'a crate::Host,
    cell: CellId,
}

impl Drop for EphemeralOpening<'_> {
    fn drop(&mut self) {
        let mut inner = self.host.halts.0.lock().unwrap();
        // Stamp completion under the registry lock before releasing in-flight protection so any
        // concurrent prune whose `snapshot_gen` was captured before the ephemeral ring/cache/halt
        // became visible cannot erase the marker (review 291 finding 1678).
        if inner.ephemeral.contains_key(&self.cell) {
            inner.ephemeral_gen = inner.ephemeral_gen.saturating_add(1);
            let noted_gen = inner.ephemeral_gen;
            inner.ephemeral.insert(self.cell, noted_gen);
        }
        if let Some(count) = inner.in_flight_ephemeral.get_mut(&self.cell) {
            if *count <= 1 {
                inner.in_flight_ephemeral.remove(&self.cell);
            } else {
                *count -= 1;
            }
        }
    }
}

/// cladefs: marks `cell` as an in-flight host-local ephemeral open/create/fork on `host`,
/// bumping `ephemeral_gen` and returning an RAII guard that pins it against pruning until the
/// operation finishes (board 15202, review 288 #1649, review 290 #1665).
pub fn begin_ephemeral_on(host: &crate::Host, cell: CellId) -> EphemeralOpening<'_> {
    let mut inner = host.halts.0.lock().unwrap();
    inner.ephemeral_gen = inner.ephemeral_gen.saturating_add(1);
    let noted_gen = inner.ephemeral_gen;
    inner.ephemeral.insert(cell, noted_gen);
    *inner.in_flight_ephemeral.entry(cell).or_insert(0) += 1;
    EphemeralOpening { host, cell }
}

/// cladefs: clears `cell`'s ephemeral provenance marker (called when an ephemeral cell is promoted
/// to bucket-backed; review 290 finding 1664).
pub fn clear_ephemeral_on(host: &crate::Host, cell: CellId) {
    host.halts.0.lock().unwrap().ephemeral.remove(&cell);
}

/// cladefs: whether `cell` is currently tracked as a host-local ephemeral cell on `host`
/// (board 15202, review 288 finding 1649).
pub fn is_ephemeral_on(host: &crate::Host, cell: CellId) -> bool {
    host.halts.0.lock().unwrap().ephemeral.contains_key(&cell)
}

/// cladefs: returns `Some(ephemeral_gen)` if any ephemeral provenance markers are currently
/// tracked on `host`, or `None` when empty (fast path for periodic pruning; review 290 #1665/#1666).
pub fn ephemeral_generation_on(host: &crate::Host) -> Option<u64> {
    let inner = host.halts.0.lock().unwrap();
    (!inner.ephemeral.is_empty()).then_some(inner.ephemeral_gen)
}

/// cladefs: drops tracked ephemeral cell IDs noted at or before `snapshot_gen` that are neither
/// in-flight nor present in `keep` (active/cached/ring cells), preventing both concurrent-open
/// erasure and unbounded growth between event gaps (review 288 #1649, review 290 #1665/#1666).
pub fn prune_ephemeral_on(
    host: &crate::Host,
    keep: &std::collections::BTreeSet<CellId>,
    snapshot_gen: u64,
) {
    let mut inner = host.halts.0.lock().unwrap();
    let RegistryInner { ephemeral, in_flight_ephemeral, .. } = &mut *inner;
    ephemeral.retain(|cell, noted_gen| {
        *noted_gen > snapshot_gen || in_flight_ephemeral.contains_key(cell) || keep.contains(cell)
    });
}

/// A guard of an open cell's lock: which halts the open cell if a panic drops it, holding the lock.
pub struct CellGuard<'a, G> {
    guard: G,
    halt: &'a Halt,
    lock: &'static str,
}

impl<G: Deref> Deref for CellGuard<'_, G> {
    type Target = G::Target;

    fn deref(&self) -> &G::Target {
        &self.guard
    }
}

impl<G: DerefMut> DerefMut for CellGuard<'_, G> {
    fn deref_mut(&mut self) -> &mut G::Target {
        &mut self.guard
    }
}

// Before the guard is dropped, which lets the lock go: whoever takes it next finds the open cell
// halted.
impl<G> Drop for CellGuard<'_, G> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.halt.halt(|| format!("a panic holding its {} lock", self.lock));
        }
    }
}

/// A mutex of an open cell's, locked only through its halt ([`CellMutex::lock`]).
pub struct CellMutex<T> {
    /// What the open cell's log calls it.
    name: &'static str,
    lock: Mutex<T>,
}

impl<T> CellMutex<T> {
    pub const fn new(name: &'static str, value: T) -> Self {
        Self { name, lock: Mutex::new(value) }
    }

    /// Locks it, for the open cell `halt` halts: `EIO` if it is halted.
    pub fn lock<'a>(&'a self, halt: &'a Halt) -> Result<CellGuard<'a, MutexGuard<'a, T>>> {
        halt.guard(self.name, self.lock.lock())
    }
}

/// A reader-writer lock of an open cell's, locked only through its halt, as a [`CellMutex`] is.
/// cladefs: awaited, holding no thread while another holds it, and held across the open cell's own
/// awaits, as its holders' work waits for the open cell's (board 2946): tokio's, whose guards a
/// task sends; poisoned never, a panic holding it halting the open cell as its guard drops.
pub struct CellRwLock<T> {
    /// What the open cell's log calls it.
    name: &'static str,
    lock: RwLock<T>,
}

impl<T> CellRwLock<T> {
    pub fn new(name: &'static str, value: T) -> Self {
        Self { name, lock: RwLock::new(value) }
    }

    /// Locks it shared, for the open cell `halt` halts: `EIO` if it is halted. A panic holding it
    /// shared halts the open cell too, which poisons no reader-writer lock.
    pub async fn read<'a>(
        &'a self,
        halt: &'a Halt,
    ) -> Result<CellGuard<'a, RwLockReadGuard<'a, T>>> {
        halt.guard(self.name, Ok(self.lock.read().await))
    }

    /// Locks it alone, for the open cell `halt` halts: `EIO` if it is halted.
    pub async fn write<'a>(
        &'a self,
        halt: &'a Halt,
    ) -> Result<CellGuard<'a, RwLockWriteGuard<'a, T>>> {
        halt.guard(self.name, Ok(self.lock.write().await))
    }
}

#[cfg(any(test, feature = "testing"))]
pub mod tests {
    use super::*;

    /// The open cell's lock a test asks to be panicked holding, once: as it is next taken.
    static PANIC_HOLDING: Mutex<Option<&'static str>> = Mutex::new(None);

    /// Panics holding the open cell's lock called `lock` as it is next taken, by any open cell: a
    /// bug's panic under it, as a lazily made resource's `expect` was in TASK-104 and TASK-150.20.
    pub fn panic_holding(lock: &'static str) {
        *PANIC_HOLDING.lock().unwrap() = Some(lock);
    }

    pub(super) fn panic_if_asked(lock: &'static str) {
        let mut asked = PANIC_HOLDING.lock().unwrap();
        if *asked == Some(lock) {
            *asked = None;
            drop(asked);
            panic!("a panic holding an open cell's {lock} lock, as a test asks");
        }
    }

    /// A panic holding an open cell's lock halts the open cell: that lock and every other of the
    /// open cell's refuse with `EIO` from then on, once let go of, rather than panic at its poison
    /// or let the open cell be read past it; another open cell's are untouched.
    #[cfg(test)]
    #[test]
    fn a_panic_holding_a_lock_halts_its_open_cell() {
        let cell = crate::host_cell::new_alone();
        let (halt, other) =
            (Halt::new(Path::new("cell"), cell), Halt::new(Path::new("other"), cell));
        let (lock, rw) = (CellMutex::new("first", 1), CellRwLock::new("second", 2));
        let panicked = std::panic::catch_unwind(|| {
            let mut guard = lock.lock(&halt).unwrap();
            *guard += 1;
            panic!("a bug, holding the lock");
        });
        assert!(panicked.is_err());
        assert!(halt.is_halted());
        assert_eq!(lock.lock(&halt).err(), Some(Errno::EIO));
        assert_eq!(futures::executor::block_on(rw.read(&halt)).err(), Some(Errno::EIO));
        assert_eq!(futures::executor::block_on(rw.write(&halt)).err(), Some(Errno::EIO));
        assert_eq!(halt.check(), Err(Errno::EIO));
        let unhalted = CellMutex::new("third", 3);
        assert_eq!(*unhalted.lock(&other).unwrap(), 3);
        assert_eq!(other.check(), Ok(()));
    }

    /// A panic holding an open cell's reader-writer lock shared, which poisons no lock, halts the
    /// open cell too.
    #[cfg(test)]
    #[test]
    fn a_panic_holding_a_lock_shared_halts_its_open_cell() {
        let halt = Halt::new(Path::new("cell"), crate::host_cell::new_alone());
        let rw = CellRwLock::new("shared", ());
        // Its guard a tokio lock's, which is no `RefUnwindSafe`: the halt is what it checks.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = futures::executor::block_on(rw.read(&halt)).unwrap();
            panic!("a bug, holding the lock shared");
        }));
        assert!(panicked.is_err());
        assert_eq!(futures::executor::block_on(rw.write(&halt)).err(), Some(Errno::EIO));
    }

    /// Dropping `EphemeralOpening` advances `ephemeral_gen` so a concurrent prune whose
    /// `snapshot_gen` was captured before completion cannot erase the newly published cell's
    /// ephemeral provenance marker (review 291 finding 1678).
    #[cfg(test)]
    #[test]
    fn ephemeral_opening_drop_advances_generation_against_stale_prune() {
        let host = crate::Host::new();
        let cell = crate::host_cell::new_alone();
        let guard = begin_ephemeral_on(&host, cell);
        let stale_gen = ephemeral_generation_on(&host).expect("marker recorded");
        drop(guard);
        let empty = std::collections::BTreeSet::new();
        prune_ephemeral_on(&host, &empty, stale_gen);
        assert!(
            is_ephemeral_on(&host, cell),
            "stale snapshot_gen from before EphemeralOpening::drop must not erase marker"
        );
        let fresh_gen = ephemeral_generation_on(&host).expect("marker still present");
        assert!(fresh_gen > stale_gen);
        prune_ephemeral_on(&host, &empty, fresh_gen);
        assert!(!is_ephemeral_on(&host, cell), "fresh snapshot_gen should prune dead marker");
    }
}
